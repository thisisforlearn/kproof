# USB gadget hunt: UAC function drivers (f_uac1 / f_uac2)

- Date: 2026-12-08
- Tree: `D:\bugs-in-linux\linux` (mainline, shallow clone, no git history)
- Scope read: `drivers/usb/gadget/**` (function drivers, composite, configfs, udc core)
- Hint investigated: syzbot `memory leak in build_fu_desc` (USB gadget). It was real, and it is one
  symptom of a larger shared-global-state bug in `f_uac2.c` (and the same pattern in `f_uac1.c`).

## Ranked findings

| # | Finding | Location | Class | Severity | Upstream status |
|---|---------|----------|-------|----------|-----------------|
| 1 | `f_uac2`: feature-unit descriptors live in file-scope pointers. Every additional bind overwrites them (leak), parallel bind/unbind can double-free or UAF them, and control handlers dereference them at runtime (NULL deref / stale ID). | `drivers/usb/gadget/function/f_uac2.c:237-238, 767-785, 1061-1072, 1349-1354, 2275-2278` | memory leak, double free, UAF, NULL deref | High | Open. syzbot `da5ce3f4a00c8cbe0d4e`; patches pending (Vineet Thakran v3 3/6; Shuaibo Sun) |
| 2 | `f_uac1`: same pattern for the AC header and feature-unit descriptors, and the file-scope `f_audio_desc[]` array is rebuilt on every bind. Same leak/UAF/double-free consequences. | `drivers/usb/gadget/function/f_uac1.c:84, 126-127, 1030-1049, 1272-1289, 1487-1497, 1815-1831` | memory leak, double free, UAF | High | Open. Patches pending (Vineet Thakran v3 5/6 and 6/6) |
| 3 | `f_uac2`: the six `set_ep_max_packet_size_bint()` error paths in `afunc_bind()` `return` directly instead of jumping to `err_free_fu`, leaking the feature-unit descriptors. Latent: the function only fails for an unknown speed and all six callers pass handled speeds. | `drivers/usb/gadget/function/f_uac2.c:1206-1246` | error-path leak (latent) | Low | Patch pending (Shuaibo Sun, 2026-12-08); not reachable today |

---

## Finding 1: `f_uac2` feature-unit descriptors are shared file-scope state

### Evidence

The descriptors are file-scope pointers, not fields of `struct f_uac2`:

`drivers/usb/gadget/function/f_uac2.c:237-238`
```c
237 static struct uac2_feature_unit_descriptor *in_feature_unit_desc;
238 static struct uac2_feature_unit_descriptor *out_feature_unit_desc;
```

They are heap-allocated in `build_fu_desc()`:

`f_uac2.c:767-785`
```c
767 static struct uac2_feature_unit_descriptor *build_fu_desc(int chmask)
768 {
769 	struct uac2_feature_unit_descriptor *fu_desc;
770 	int channels = num_channels(chmask);
771 	int fu_desc_size = UAC2_DT_FEATURE_UNIT_SIZE(channels);
772
773 	fu_desc = kzalloc(fu_desc_size, GFP_KERNEL);
774 	if (!fu_desc)
775 		return NULL;
```

and assigned to those globals by `afunc_bind()`:

`f_uac2.c:1061-1072`
```c
1061 	if (FUOUT_EN(uac2_opts)) {
1062 		out_feature_unit_desc = build_fu_desc(uac2_opts->c_chmask);
1063 		if (!out_feature_unit_desc)
1064 			return -ENOMEM;
1065 	}
1066 	if (FUIN_EN(uac2_opts)) {
1067 		in_feature_unit_desc = build_fu_desc(uac2_opts->p_chmask);
1068 		if (!in_feature_unit_desc) {
1069 			ret = -ENOMEM;
1070 			goto err_free_fu;
1071 		}
1072 	}
```

The only frees are the error label and `afunc_unbind()`; both free whatever the globals
currently point to and then set them to NULL:

`f_uac2.c:1349-1354`
```c
1349 err_free_fu:
1350 	kfree(out_feature_unit_desc);
1351 	out_feature_unit_desc = NULL;
1352 	kfree(in_feature_unit_desc);
1353 	in_feature_unit_desc = NULL;
1354 	return ret;
```

`f_uac2.c:2266-2279`
```c
2266 static void afunc_unbind(struct usb_configuration *c, struct usb_function *f)
2267 {
2268 	struct g_audio *agdev = func_to_g_audio(f);
2269
2270 	g_audio_cleanup(agdev);
2271 	usb_free_all_descriptors(f);
2272
2273 	agdev->gadget = NULL;
2274
2275 	kfree(out_feature_unit_desc);
2276 	out_feature_unit_desc = NULL;
2277 	kfree(in_feature_unit_desc);
2278 	in_feature_unit_desc = NULL;
2279 }
```

The same pointers are dereferenced at runtime by class-request handlers through macros:

`f_uac2.c:34-35`
```c
34 #define USB_OUT_FU_ID	(out_feature_unit_desc->bUnitID)
35 #define USB_IN_FU_ID	(in_feature_unit_desc->bUnitID)
```

`f_uac2.c:1561-1562` (also 1650-1651, 1740-1741, 1794-1795)
```c
1561 	} else if ((FUIN_EN(opts) && (entity_id == USB_IN_FU_ID)) ||
1562 			(FUOUT_EN(opts) && (entity_id == USB_OUT_FU_ID))) {
```

### Why two `afunc_bind()` calls happen (reachability)

Configfs only rejects a duplicate link **inside one configuration**, and it creates a new
`usb_function` per link, so the same function instance can be linked into several
configurations, and several instances can be linked into one configuration:

`drivers/usb/gadget/configfs.c:462-476`
```c
462 	list_for_each_entry(f, &cfg->func_list, list) {
463 		if (f->fi == fi) {
464 			ret = -EEXIST;
465 			goto out;
466 		}
467 	}
468
469 	f = usb_get_function(fi);
```

All configurations of a gadget are bound at once:

`configfs.c:1770-1775` and `1801-1808`
```c
1770 	/* Go through all configs, attach all functions */
1771 	list_for_each_entry(c, &gi->cdev.configs, list) {
...
1801 		list_for_each_entry_safe(f, tmp, &cfg->func_list, list) {
1802 			list_del(&f->list);
1803 			ret = usb_add_function(c, f);
```

and unbind walks the bound functions in reverse order:

`configfs.c:1594-1602`
```c
1594 		list_for_each_entry_safe_reverse(f, tmp, &c->functions, list) {
1595
1596 			list_move(&f->list, &cfg->func_list);
1597 			if (f->unbind) {
...
1601 				f->unbind(c, f);
```

`usb_add_function()` calls `function->bind()` with no global serialization
(`composite.c:332-333`). The per-gadget `gi->lock` does not help across two gadget
directories, and the UDC core drops `udc_lock` before calling the driver's bind:

`drivers/usb/gadget/udc/core.c:1658-1671`
```c
1658 	mutex_lock(&udc_lock);
...
1665 	mutex_unlock(&udc_lock);
...
1671 	ret = driver->bind(udc->gadget, driver);
```

So two gadgets on two UDCs (e.g., dummy_hcd and vudc) run `afunc_bind()` concurrently,
and a bind can run concurrently with the other gadget's `afunc_unbind()`.

### Trigger

Sequential, deterministic leak:
1. `mkdir functions/uac2.0`, `mkdir functions/uac2.1`, link both into one configuration
   (or link `uac2.0` into two configurations).
2. Write a UDC name to `UDC`; `afunc_bind()` runs twice and the second `build_fu_desc()`
   pair overwrites the first pair.
3. Write `""` to `UDC`; unbind runs for both functions, but only the last pair is freed.
4. kmemleak reports the first pair of `build_fu_desc()` allocations (32-byte objects in the
   syzbot report).

Parallel memory corruption:
1. Two gadget directories, each with a uac2 function, bound to two different UDCs.
2. Bind/unbind them in parallel (or one unbinds while the other binds).
3. `kfree(out_feature_unit_desc); out_feature_unit_desc = NULL;` is not atomic, so two
   unbinds can free the same pointer (double free), and a bind can keep using the
   descriptor in `setup_descriptor()` (`f_uac2.c:892-973`) after another CPU freed it.

### Consequence

- Deterministic `kmemleak` leak on every multi-instance bind/unbind cycle (this is the
  syzbot report: `build_fu_desc+0x3f ... afunc_bind+0x1414` at `f_uac2.c:1062/1067`).
- Double free / slab-use-after-free on concurrent bind/unbind.
- NULL pointer dereference (or a wrong entity ID) in `in_rq_cur()`, `in_rq_range()`,
  `out_rq_cur()` and `out_rq_cur_complete()` once one instance unbinds and NULLs the
  globals while another instance is still enumerated and serving control requests.

### Confidence

High for the leak and for the double-free/NULL-deref mechanics: every step is visible in
the quoted code, and the leak is independently confirmed by the syzbot report. The
parallel-corruption variant requires two UDCs, which is a system setup requirement, not a
code assumption.

### Disproof test

The finding would be disproved if configfs refused to link one function instance into more
than one configuration (it only checks the current config, `configfs.c:462-467`), or if two
instances of the same function could not both bind (nothing in `usb_add_function()` or
`afunc_alloc()` prevents it), or if the UDC core serialized all `->bind` calls (it drops
`udc_lock` at `udc/core.c:1665` before calling bind at 1671). None of these hold in this tree.

### Fix sketch (not applied)

- Move `in_feature_unit_desc`/`out_feature_unit_desc` into `struct f_uac2` (or make them
  locals of `afunc_bind()`), and free them right after `usb_assign_descriptors()` succeeds,
  since it deep-copies the descriptor contents (`config.c:68-103`).
- Store the feature-unit unit IDs in `struct f_uac2` at bind time and use those fields in
  the request handlers instead of dereferencing shared pointers.
- Serialize `afunc_bind()`/`afunc_unbind()` with a file-scope mutex (as `f_midi2` does) if
  the descriptors remain shared at all.

### Existing patches

`lore.kernel.org` could not be queried directly (Anubis anti-bot challenge), so I searched
the Marc mirror of the linux-usb archive:

- syzbot report: `[syzbot] [usb?] memory leak in build_fu_desc`, 2026-12-03,
  Message-ID `6b113379.3ba11d86.1c9c77.004a.GAE@google.com`,
  https://marc.info/?l=linux-usb&m=179629280370163&w=2
  Dashboard: https://syzkaller.appspot.com/bug?extid=da5ce3f4a00c8cbe0d4e
- Vineet Thakran, `[PATCH v3 0/6] usb: gadget: f_uac1/f_uac2: fix descriptor leaks,
  NULL deref and bind race with multiple instances`, 2026-12-06,
  Message-ID `20261206113255.91550-1-vineet789thakran@gmail.com`,
  https://marc.info/?l=linux-usb&m=179655681068977&w=2
  (patch 3/6 "f_uac2: fix feature unit descriptor leak":
  https://marc.info/?l=linux-usb&m=179655682768993&w=2)
- Shuaibo Sun, `[PATCH] usb: gadget: f_uac2: free feature unit descriptors on error paths`,
  2026-12-08, Message-ID `e932cb12e53b482dafadb637cad53df8@gmail.com`,
  https://marc.info/?l=linux-usb&m=179673704406573&w=2

Note: the pending series is based on `e5aad2bdbbee`; line numbers here are from this
checkout and differ slightly from the patch context.

---

## Finding 2: `f_uac1` shares the AC header and feature-unit descriptors across instances

### Evidence

`f_uac1.c:84, 126-127`
```c
84 static struct uac1_ac_header_descriptor *ac_header_desc;
...
126 static struct uac_feature_unit_descriptor *in_feature_unit_desc;
127 static struct uac_feature_unit_descriptor *out_feature_unit_desc;
```

`build_fu_desc()` allocates (`f_uac1.c:1030-1049`), `f_audio_bind()` assigns:

`f_uac1.c:1272-1289`
```c
1272 	ac_header_desc = build_ac_header_desc(audio_opts);
1273 	if (!ac_header_desc)
1274 		return -ENOMEM;
1275
1276 	if (FUOUT_EN(audio_opts)) {
1277 		out_feature_unit_desc = build_fu_desc(audio_opts->c_chmask);
1278 		if (!out_feature_unit_desc) {
1279 			status = -ENOMEM;
1280 			goto fail;
1281 		}
1282 	}
1283 	if (FUIN_EN(audio_opts)) {
1284 		in_feature_unit_desc = build_fu_desc(audio_opts->p_chmask);
1285 		if (!in_feature_unit_desc) {
1286 			status = -ENOMEM;
1287 			goto err_free_fu;
1288 		}
1289 	}
```

Error cleanup and unbind free and NULL the globals:

`f_uac1.c:1489-1497`
```c
1489 err_free_fu:
1490 	kfree(out_feature_unit_desc);
1491 	out_feature_unit_desc = NULL;
1492 	kfree(in_feature_unit_desc);
1493 	in_feature_unit_desc = NULL;
1494 fail:
1495 	kfree(ac_header_desc);
1496 	ac_header_desc = NULL;
1497 	return status;
```

`f_uac1.c:1815-1831`
```c
1815 static void f_audio_unbind(struct usb_configuration *c, struct usb_function *f)
...
1819 	g_audio_cleanup(audio);
1820 	usb_free_all_descriptors(f);
1821
1822 	kfree(out_feature_unit_desc);
1823 	out_feature_unit_desc = NULL;
1824 	kfree(in_feature_unit_desc);
1825 	in_feature_unit_desc = NULL;
1826
1827 	kfree(ac_header_desc);
1828 	ac_header_desc = NULL;
1829
1830 	audio->gadget = NULL;
1831 }
```

Runtime dereference of the same globals (`f_uac1.c:26-27` define the macros, used at
499-500, 550-551, 597-598, 644-645, 696-697 and 745-746), e.g.:

`f_uac1.c:499-503`
```c
499 	if ((FUIN_EN(opts) && (entity_id == USB_IN_FU_ID)) ||
500 			(FUOUT_EN(opts) && (entity_id == USB_OUT_FU_ID))) {
...
503 		if (FUIN_EN(opts) && (entity_id == USB_IN_FU_ID))
```

In addition, `setup_descriptor()` rebuilds the file-scope descriptor array on every bind:

`f_uac1.c:1139-1154`
```c
1139 	i = 0;
1140 	f_audio_desc[i++] = USBDHDR(&ac_interface_desc);
1141 	f_audio_desc[i++] = USBDHDR(ac_header_desc);
...
1146 		if (FUOUT_EN(opts))
1147 			f_audio_desc[i++] = USBDHDR(out_feature_unit_desc);
...
1153 		if (FUIN_EN(opts))
1154 			f_audio_desc[i++] = USBDHDR(in_feature_unit_desc);
```

(`f_audio_desc[]` is declared at `f_uac1.c:261`; `f_audio_desc` and `f_audio_ss_desc`
at 333 are then deep-copied by `usb_assign_descriptors()` at 1443-1444.)

### Trigger

Same as Finding 1, using `uac1` instead of `uac2`: two instances in one config, or one
instance in two configs, then bind/unbind; or two gadgets on two UDCs bound/unbound in
parallel. The AC header adds a third leaked object per overwritten bind.

### Consequence

- Leak of the first bind's AC header and feature-unit descriptors.
- Double free / slab-use-after-free when binds/unbinds of two gadgets overlap (the
  `f_audio_desc[]` rebuild is also an unsynchronized write while another bind is copying it
  in `usb_assign_descriptors()`).
- NULL deref in the class-request handlers after any instance unbinds.

### Confidence

High, same reasoning as Finding 1.

### Disproof test

Same as Finding 1: would need configfs to reject the second link or the second bind, or a
global bind lock. None exists in this tree.

### Fix sketch (not applied)

- Make `ac_header_desc`, `in_feature_unit_desc` and `out_feature_unit_desc` local variables
  of `f_audio_bind()` and free them after `usb_assign_descriptors()` has copied them.
- Keep the feature-unit IDs in `struct f_uac1` and use those in the class-request handlers.
- Protect the rebuild of `f_audio_desc[]`/`f_audio_ss_desc[]` and the static terminal
  descriptors with a file-scope mutex (or move them into per-instance storage).

### Existing patches

- Vineet Thakran v3, patches 5/6 and 6/6 (same series as above):
  https://marc.info/?l=linux-usb&m=179655683769006&w=2
- No syzbot report for uac1 found in the linux-usb archive.

---

## Finding 3 (low, latent): direct returns leak FU descriptors in `afunc_bind()`

### Evidence

`f_uac2.c:1206-1218` (six identical patterns, lines 1206-1246)
```c
1206 	ret = set_ep_max_packet_size_bint(dev, uac2_opts, &fs_epin_desc,
1207 					USB_SPEED_FULL, true);
1208 	if (ret < 0) {
1209 		dev_err(dev, "%s:%d Error!\n", __func__, __LINE__);
1210 		return ret;
1211 	}
1212
1213 	ret = set_ep_max_packet_size_bint(dev, uac2_opts, &fs_epout_desc,
1214 					USB_SPEED_FULL, false);
1215 	if (ret < 0) {
1216 		dev_err(dev, "%s:%d Error!\n", __func__, __LINE__);
1217 		return ret;
1218 	}
```

`set_ep_max_packet_size_bint()` only fails in the `default:` branch of its speed switch
(`f_uac2.c:741-743`), and all six callers pass `USB_SPEED_FULL`, `USB_SPEED_HIGH` or
`USB_SPEED_SUPER`, all handled at 710-739.

### Consequence

If reached, the feature-unit descriptors (and the autoconfigured interrupt endpoint at
1190) are not released. Today it is unreachable, so it is a latent cleanup bug rather than
an exploitable one.

### Confidence

High that the code leaks when reached; none that it can be reached in this tree.

### Fix sketch (not applied)

Replace the six `return ret;` with `goto err_free_fu;` so the existing cleanup runs; keep the
`usb_ep_autoconfig_reset()` behaviour of the composite error path in mind (the endpoint is
released when the gadget rebinds).

### Existing patch

Shuaibo Sun, 2026-12-08 (same patch as cited under Finding 1).

---

## Areas reviewed without a reportable finding

- `f_fs.c` endpoint/IO lifetime: `epfile->ep` is invalidated under `ffs->eps_lock`
  (2516-2540), the unbind path disables endpoints and drains `io_completion_wq` before
  freeing requests (4211-4254), and `usb_ep_disable()` is documented to complete pending
  requests (udc/core.c:144-176).
- `f_fs.c` DMABUF ioctls: attach checks `gadget`/`sg_supported` (1543-1556), request/fence
  ownership is handed to `ffs_dmabuf_cleanup()` and the reservation object (1429-1481,
  1653-1802); I found no concrete lifetime break, though this is the newest and least
  exercised code in the directory.
- `f_uvc.c` bind/unbind: error paths funnel through `v4l2_error`/`error` (887-900) and
  unbind waits for the V4L2 release before freeing `control_req`/`control_buf`
  (1022-1086).
- `f_midi2.c`: descriptor mutations are serialized by `f_midi2_desc_mutex` (1900, 1984,
  2067-2072); bind/unbind cleanup is balanced (1953-2097).
- `f_hid.c`: request ownership is split between `write_spinlock`/`read_spinlock` and the
  completed-request list is freed in `hidg_disable()` (995-1035).
- `udc/core.c`: `usb_ep_queue()` refuses requests on a disabled addressed endpoint
  (294-312); `usb_ep_free_request()` documents the "not queued" caller guarantee
  (209-224).

## Summary

1. `f_uac2` stores its feature-unit descriptors in file-scope pointers (`f_uac2.c:237-238`), so a second bind overwrites the first allocation (leak) and parallel bind/unbind can double-free or UAF them (`2275-2278`).
2. The same globals are dereferenced by control handlers (`f_uac2.c:34-35, 1561-1562`), so unbinding one instance while another is enumerated gives a NULL deref or a wrong entity ID.
3. `f_uac1` has the identical pattern for the AC header and feature-unit descriptors plus a rebuilt `f_audio_desc[]` array (`f_uac1.c:84, 126-127, 1139-1154, 1815-1831`).
4. The syzbot `build_fu_desc` leak (`da5ce3f4a00c8cbe0d4e`) is one symptom; pending fixes are Vineet Thakran's v3 series and a Shuaibo Sun cleanup patch, found on the Marc mirror because lore.kernel.org is bot-protected.
5. Lower value: six direct `return`s in `afunc_bind()` bypass `err_free_fu` (`f_uac2.c:1206-1246`); currently unreachable because all callers pass speeds handled by `set_ep_max_packet_size_bint()`.
