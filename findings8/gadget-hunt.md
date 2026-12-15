# kproof findings8 — USB gadget core hunt (2026-12-15)

Scope (exclusive, read-only): `linux/drivers/usb/gadget/udc/core.c`,
`composite.c`, `configfs.c` (+ `usbstring.c`/`config.c`/`u_os_desc.h` only as
direct call context). Controller drivers audited **only** to judge
dummy_hcd proof feasibility. Kernel tree: `36727e33dc6a7655d52370afb22696a0b418d70c`
(2026-12-07, v7.4-rc6, shallow clone). No kernel files modified, no build/run
(per instructions); every line below re-read and confirmed in-tree.

## Duplicate gate (hard gate, done 2026-12-15)

Method: lore.kernel.org `all/` full-text via a real browser (the plain
websearch tool returned HTTP 402 and lore/PatchWork bot-walled the scripted
fetcher with Anubis; the browser search itself succeeded). PatchWork
linux-usb checked in its unauthenticated recent-50 view (full-text search
needs login → PatchWork gate is **partial**; no matching titles in the
recent 50). Syzbot checked via lore syzbot mail (no syzbot report found for
candidates 1–3; the one syzbot gadget-configfs hit, below, is for a dropped
duplicate). **Re-run PatchWork full-text before submitting any candidate.**

Two of the strongest-looking bugs found were already submitted and are
**dropped** (see "Dropped duplicates").

---

## Candidate 1 — configfs OTG descriptor is a shared global: one gadget's unbind frees another gadget's descriptor (score 4/5)

**Severity/proof: 4/5.** Deterministic sequential trigger (no race needed for
the NULL-memcpy crash; a race additionally gives UAF). Proof is very feasible
in QEMU with `CONFIG_USB_DUMMY_HCD` + `dummy_hcd num=2`.

### Evidence

- `drivers/usb/gadget/configfs.c:35` — one file-global for all configfs gadgets:
  ```c
  static const struct usb_descriptor_header *otg_desc[2];
  ```
- `configfs.c:1757-1778` (`configfs_composite_bind`): allocated only if
  `!otg_desc[0]`, initialised from the **first** gadget that binds, then every
  later OTG gadget's configs alias it: `c->descriptors = otg_desc;` (1777-1778).
- `configfs.c:1845-1846` (`configfs_composite_unbind`): **any** gadget's unbind
  unconditionally frees it and NULLs slot 0:
  ```c
  kfree(otg_desc[0]);
  otg_desc[0] = NULL;
  ```
  The other gadget is still bound; its `c->descriptors` still points at the
  (static) array whose `[0]` is now NULL/freed.
- Consumer 1 (silent truncation): `composite.c:585-592` `config_buf()` passes
  `config->descriptors` to `usb_descriptor_fillbuf()` (`config.c:43-51`),
  which stops at the NULL entry — gadget B's config descriptor silently loses
  its OTG descriptor after gadget A unbinds.
- Consumer 2 (crash): `composite.c:1881-1882`, GET_DESCRIPTOR(OTG):
  ```c
  value = min_t(int, w_length, otg_desc_len);
  memcpy(req->buf, config->descriptors[0], value);
  ```
  No NULL check on `config->descriptors[0]`. After A unbinds this is
  `memcpy(dst, NULL, 3..8)` — host-triggerable NULL deref on gadget B.
  (Concurrent case: B's setup runs under B's `gi->spinlock`, A's unbind takes
  only A's — the fillbuf/memcpy can also read the element mid-free → UAF read
  of the 3/8-byte `kzalloc`'d descriptor from `config.c:160-173`.)
- Sub-issue, same root cause: if `configfs_composite_bind` fails after
  line 1760, `gadget_bind_driver` (`udc/core.c:1671-1673,1703-1713`) goes to
  `err_bind` **without** calling `unbind`, so the allocation leaks and stays
  cached for reuse by a different gadget (wrong `otg_caps` initialisation).
  Verified: Haoli Zhang's v3 patch (below) only touches this code as context
  (`otg_desc[0] = NULL;` unchanged).

Legacy gadget drivers use the same static pattern per-module, but each legacy
driver is a singleton (`is_bound`), so the aliasing is configfs-specific:
multiple `usb_gadget` configfs instances bound to different UDCs are supported.

### Duplicate gate

Lore queries `"otg_desc" gadget configfs bind unbind`,
`"configfs_composite_unbind" otg`, `"otg_desc[0]"`, `"usb_otg_descriptor_alloc" configfs patch`,
`gadget_is_otg configfs otg_desc patch` — no patch fixing the shared global
found (nearest hits are the dropped strings series whose diff I inspected:
only context lines around `otg_desc`). No syzbot report. PatchWork: no
matching title in recent-50 (partial, see above).

### Proof plan (dummy_hcd in QEMU)

Config: `CONFIG_USB_GADGET=y, CONFIG_USB_CONFIGFS=y,
CONFIG_USB_CONFIGFS_ACM=y (or F_LB_SS), CONFIG_USB_DUMMY_HCD=y/m,
CONFIG_USBFS=y`. Load `dummy_hcd num=2` (module param at
`udc/dummy_hcd.c:103`; `dum->gadget.is_otg = 1` at `dummy_hcd.c:1128`, so no
OTG hardware needed). Create two configfs gadgets `gA`/`gB`, each with a
config + one function, bind `gA→dummy_udc.0`, `gB→dummy_udc.1`; verify B
enumerates with an OTG descriptor in its config blob. Unbind A
(`echo "" > gA/UDC`). Then (a) re-read B's config descriptor from the host
side — OTG descriptor gone; (b) submit a raw control transfer
GET_DESCRIPTOR(DEVICE→OTG, wLength=8) to B via usbfs/`URB control_msg` —
NULL-deref KASAN splat at `composite.c:1882`. Optional race variant: loop
(b) while toggling A's bind/unbind for the UAF read in fillbuf.

### Fix direction

Make the descriptor per-`gadget_info` (allocate in bind, free + clear
`c->descriptors` in unbind/bind-failure), and defensively NULL-check
`config->descriptors[0]` in the `USB_DT_OTG` case of `composite_setup`.

---

## Candidate 2 — legacy composite bind-failure path NULL-derefs `cdev->driver` (score 3/5)

**Severity/proof: 3/5.** Panic on an ENOMEM/sysfs-error bind path; fix is
tiny and clearly correct, but triggering needs fault injection.

### Evidence

- `composite.c:2538-2550` (`composite_bind`): `cdev = kzalloc_obj(*cdev)`
  (so `cdev->driver == NULL`), then `composite_dev_prepare()`; on failure
  `goto fail` → `__composite_unbind(gadget, false)` (2575-2576).
- `composite.c:2409-2432` (`composite_dev_prepare`): `cdev->driver = composite;`
  is assigned at line **2432**, after all three failure exits
  (ep0 request alloc 2416-2418, 4 KiB buffer alloc 2420-2422,
  `device_create_file` 2424-2426).
- `composite.c:2334-2338` (`__composite_unbind`):
  ```c
  struct usb_gadget_strings *gstr = cdev->driver->strings[0];   /* NULL deref */
  struct usb_string *dev_str = gstr->strings;
  ```
  Also assumes `strings[0]` non-NULL (line 2353 repeats `cdev->driver->unbind`).

Reachable with any legacy composite gadget (e.g. `g_acm_ms`, `g_ether`)
binding to dummy_hcd when the ep0 request/buffer allocation fails. The
configfs path is unaffected (it returns the prepare error directly,
`configfs.c:1702-1704`, never calls `__composite_unbind`).

### Duplicate gate

Lore queries `"__composite_unbind" patch`, `"composite_dev_prepare" fail unbind`,
`"[syzbot]" "__composite_unbind"`, `"[syzbot]" composite_bind gadget`,
`"cdev->driver->strings" NULL` — no fix found (only unrelated 2017
`usb_composite_overwrite_options` UAF fixes). No syzbot report.

### Proof plan (dummy_hcd in QEMU)

`CONFIG_USB_DUMMY_HCD=y, CONFIG_FAILSLAB=y`, legacy gadget as module
(e.g. `g_acm_ms`). With failslab task-filtered to the `insmod` process
(`probability=1`, sweep `fail-nth` over the small allocation count between
module load and `composite_bind`), the `dummy_alloc_request`
(`dummy_hcd.c:714-727`) or the 4 KiB `kzalloc` at `composite.c:2420` fails →
bind returns error → NULL deref at `composite.c:2337` instead of a clean
`-ENOMEM`. Each miss fails an ordinary allocation and `insmod` simply
retries; the sweep is bounded and scriptable in-guest.

### Fix direction

Assign `cdev->driver = composite;` at the top of `composite_dev_prepare`
(before allocations) and/or guard `strings`/`strings[0]` in
`__composite_unbind` before the manufacturer fix-up at 2358-2359.

---

## Candidate 3 — configfs bind: config-string attach failure bypasses `purge_configs_funcs` (score 2/5)

**Severity/proof: 2/5.** Real cleanup asymmetry; impact is a half-bound
gadget on bind retry. Trigger needs string-ID exhaustion (>254) or fault
injection, and the observable symptom is state inconsistency rather than a
crash with stateless functions — hence low score.

### Evidence

- `configfs.c:1793-1797`: per-config string attach failure does
  `goto err_comp_cleanup;`
- `configfs.c:1801-1818`: every later failure in the same loop
  (`usb_add_function`, `usb_gadget_check_config`,
  `composite_os_desc_req_prepare`) does `goto err_purge_funcs;`
- `configfs.c:1824-1828`: `err_purge_funcs` calls `purge_configs_funcs(gi)`
  (`configfs.c:1584-1611`: moves functions back to `cfg->func_list`, calls
  their `unbind`, memsets interface arrays) before
  `err_comp_cleanup`/`composite_dev_cleanup`. The string-attach path skips
  it, so functions already added for earlier configs stay in
  `c->functions` half-bound, are never unbound, and are missing from
  `cfg->func_list` — a bind retry never re-runs their `bind` but
  `composite_dev_cleanup` has already reset `next_string_id` and disposed
  endpoints (`composite.c:2512,2524-2528`).
- Reachable when `usb_gstrings_attach` fails at config-string stage:
  `usb_string_ids_tab` exhausts IDs once `next_string_id >= 254`
  (`composite.c:1389-1402`; configfs allows ~250 language strings, ids are
  allocated for every entry incl. empty custom strings), or ENOMEM in
  `copy_gadget_strings` (`composite.c:1405-1424`).
- Verified against Haoli Zhang v3 (below): its diff retains this goto and
  only adds a string-ID reset in `err_comp_cleanup` — functions are still
  not purged/moved back.

### Duplicate gate

Lore queries `"err_purge_funcs" configfs`, `"purge_configs_funcs" patch gadget`,
`configfs_composite_bind string attach fail purge` — no fix found (hits are
the dropped strings series, which I diff-checked as above). No syzbot report.

### Proof plan (dummy_hcd in QEMU)

Two configs; gadget language `0x409` with manufacturer/product/serial set
plus ~250 custom string items so gadget+config1 strings consume IDs up to
253, config1 gets a string-less stateless function (loopback/source-sink),
config2 string attach then fails with `-ENODEV`. Observe bind failure with
config1's function left in `c->functions` (e.g. via tracepoints/`/sys/kernel/debug`
gadget state or a subsequent retry behaving differently from a clean bind);
then remove excess strings and rebind — config1's function is silently not
re-bound. Fault-injection variant: failslab on the `copy_gadget_strings`
allocation during the `UDC` store write.

### Fix direction

`goto err_purge_funcs` at `configfs.c:1796` (purge is a no-op-safe iterate
over empty `c->functions` when the first config fails).

---

## Dropped duplicates (hard gate — do NOT submit)

### D1. `ext_prop` type-toggle OOB read / length desync — SUBMITTED, dropped

My analysis (configfs `type` writes cycling `1→7→3→1…` double `data_len`
without reallocating `data`, because `USB_EXT_PROP_UNICODE_MULTI` is missing
from the conversion checks at `configfs.c:1312-1322,1335-1337,1366-1368` and
from `composite.c:1719-1721`; `ext_prop_len` not updated on type change) is
exactly "[PATCH] usb: gadget: configfs: fix OOB read on ext_prop type toggle"
— Tanuj Sharma, lore 2026-11-30 (`20261130212459.85640-1-ertanuj96@gmail.com`),
plus Hungyu Lin's 2026-12-11 follow-ups ("treat UNICODE_MULTI as Unicode",
"update ext_prop_len on property type change", "keep extended property
lengths consistent", "NUL-terminate…", "free ext_prop data on removal",
"fix ext_prop race with composite_setup()"). Dropped per gate.

### D2. Dropping gadget/config strings while bound (UAF in `composite_setup`) — SUBMITTED, dropped

My analysis (language/config string items freed by configfs drop while
`copy_gadget_strings` containers (`composite.c:1441-1444`) keep shallow
`s` pointers; later GET_STRING reads freed memory; plus stale
`cdev->usb_strings`/IDs across rebinds and bind-vs-configfs list races) is
"[PATCH v3 1/2] usb: gadget: configfs: unbind before dropping strings" —
Haoli Zhang, 2026-12-15 07:47 UTC (lore
`20261215074701.2410546-2-26031212468@stu.xidian.edu.cn`; PatchWork series
"usb: gadget: protect configfs strings across bind and teardown"), based on
syzbot `KASAN: slab-use-after-free Read in composite_setup` (2026-12-13,
`extid=87802e8946bb3ca6c325`). The patch (fixed-size string storage,
setup-serialised updates, `bind_lock`, reset cached pointers/IDs, unbind
before drop/release) covers these points. Dropped per gate. (Candidate 3
above was verified to survive this patch's diff.)

### D3. `usb_ep_alloc_request` tracepoint NULL req — SUBMITTED, dropped

`udc/core.c:198-203` passes a possibly-NULL `req` to
`trace_usb_ep_alloc_request`; PatchWork 2026-12-14 shows Liu Junyuan's
"[v3] usb: gadget: udc: handle NULL request in tracepoint" /
"[v4] …avoid tracing failed request allocation". Dropped.

## Investigated and rejected (evidence, not submitted)

- **Zero-length configfs writes** (`page[len-1]` at `configfs.c:284,1352,1479,1505`):
  unreachable — `fs/configfs/file.c:191-197,227-229` returns `-EFAULT` on a
  0-byte write and never calls `->store`.
- **Dropping a linked function instance**: `-EBUSY` — symlink creation bumps
  the target's `s_dependent_count` (`fs/configfs/symlink.c:139,214`;
  `fs/configfs/dir.c:1520`), so `function_drop` cannot free a linked `fi`.
- **`usb_add_function` deactivate-failure list corruption**
  (`composite.c:325-329` leaves the node linked, unlike the bind-error path
  at 334-337; configfs caller re-`list_add`s at `configfs.c:1805`):
  unreachable in-tree — during `bind`, `started==false`
  (`udc/core.c:1671-1676` starts the UDC only after bind), so
  `usb_gadget_deactivate` takes the save-state path and cannot reach the
  failing `pullup` (`udc/core.c:777-784,840-859`). Not claimed.
- **`composite_dev_cleanup` freeing ep0 requests after async dequeue**
  (`composite.c:2494-2511` vs documented async dequeue `udc/core.c:322-323`):
  dummy_hcd dequeues synchronously (`dummy_hcd.c:808-843`, giveback inline at
  839) and unbind path does `synchronize_irq` (`udc/core.c:1729-1730`);
  no dummy/QEMU proof available. Not claimed.
- **`collect_langs` bound** (`composite.c:1214-1218`): writes at most index
  126 of a 4 KiB request buffer — memory-safe.
- **`gadget_string_s_store` 126-char truncation** (`configfs.c:825-839`,
  `string[126]` at `gadget.h:878`): silent 1-char truncation, no overflow.
- **`set_config` NULL `function_descriptors`** (`composite.c:1003-1005`):
  documented "deserves to Oops" for descriptor-less functions
  (`composite.c:93-98`); driver misconfiguration, not a core bug claim.
- **`copy_gadget_strings` size arithmetic** (`composite.c:1418-1422`):
  `unsigned` overflow needs ~10^8 string entries — unreachable via configfs.

## Constraints honoured

Kernel tree untouched (read-only); no build/run/commit/push; this file is
the only write (no scratch artifacts created). Browser duplicate-search tab
was closed after use.
