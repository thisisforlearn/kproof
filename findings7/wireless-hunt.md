# Wireless core hunt — findings7/wireless-hunt.md

- Date: 2026-12-15
- Kernel (read-only): `D:\bugs-in-linux\linux`, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07, 7.4-rc6-ish, shallow tree — no local blame history)
- Scope audited (exclusive): `net/wireless/`, `net/mac80211/` only. Cross-references into `include/` headers only where needed to prove a caller's contract.
- Method: static audit of nl80211 netlink policies/parsers, mac80211 HT/VHT/HE/EHT/UHR capability ingestion, `sme.c`/`scan.c` element handling, and station/interface lifetime (timers, wiphy works, reference counts). Every finalist was re-read at the cited lines before writing. No kernel files modified, built or run (per task rules) — proof feasibility below is assessed from the code paths and stated honestly per finding.
- Duplicate gate: see "Duplicate-search log" at the end. No merged duplicate was found for any finalist; unmerged lore/PatchWork status is **UNVERIFIED** (Anubis bot wall, see log). Re-check lore before submitting.

## Summary

| # | Finding | Site(s) | Score /5 | Trigger needs |
|---|---------|---------|----------|---------------|
| 1 | UHR OMP status timer is not cancelled (and `links`/`acked` not cleared) on disconnect — a stale timer from a previous association can disconnect, or wrongly DBE-enable, the *next* association | `net/mac80211/mlme.c:4735-4767` (disconnect cleanup), armed at `net/mac80211/status.c:746-756`, acted on at `net/mac80211/mlme.c:5088-5106` | **3** | Station connected to a UHR/DBE AP, OMP request in flight, disconnect + reconnect/roam before `timeout_us` expires |
| 2 | IBSS and mesh user IE length silently truncated to `u8` — a policy-legal 300-byte IE becomes 44 bytes (256 becomes empty) in the transmitted beacon/probe response | `net/wireless/nl80211.c:14090-14093`, `include/net/cfg80211.h:3579` (out-of-scope ref), consumed at `net/mac80211/ibss.c:1760-1763`, `net/mac80211/cfg.c:3443-3450` | **3** | Local CAP_NET_ADMIN nl80211 `JOIN_IBSS` / `JOIN_MESH` with IE > 255 bytes; fully observable with `mac80211_hwsim` |
| 3 | Station `ext_capab_len` / `supported_channels_len` silently truncated to `u8` — nl80211 policies for `NL80211_ATTR_STA_EXT_CAPABILITY` and `NL80211_ATTR_STA_SUPPORTED_CHANNELS` have no maximum, but the fields are `u8` | `net/wireless/nl80211.c:1000`, `:1019`, assignments `:9692-9693`, `:9909-9910`, `:9502-9510`; fields in `include/net/cfg80211.h:1936-1940` (out-of-scope ref) | **2** | Local CAP_NET_ADMIN `NEW_STATION`/`SET_STATION` (AP/TDLS) with >255-byte attributes |
| 4 | `nl80211_calculate_ap_capabilities()` validates the HE *operation* and EHT *capability* elements in a beacon tail but only checks the fixed size of the HE *capability* element — a truncated/incosistent HE cap is accepted for `START_AP`/`SET_BEACON` | `net/wireless/nl80211.c:7154-7161` (contrast `:6814-6825`, `:7163-7172`) | **2** | Local CAP_NET_ADMIN `START_AP` with a hand-built beacon tail; observable on `mac80211_hwsim` |
| 5 | `_ieee80211_he_cap_ie_to_sta_he_cap()` reads the PPE-threshold header byte at `he_cap_ie[sizeof(he_cap_elem) + mcs_nss_size]` *before* checking `he_cap_len` — a one-byte over-read past the logical element when the buffer is exactly fixed+MCS/NSS size (unlike the correctly ordered EHT twin) | `net/mac80211/he.c:136-145` (contrast `net/mac80211/eht.c:44-51`) | **2** | Latent: in-tree callers currently pre-validate via `ieee80211_he_capa_size_ok()`, so the read is past the *element* but inside the enclosing skb/scratch allocation — defense-in-depth fix |

Score = mergeability × impact × proof feasibility, /5. None of these is claimed as a remotely triggerable memory-corruption exploit; findings 2–4 need a local privileged nl80211 client (the usual `hostapd`/`wpa_supplicant` threat model for this API — the kernel should still not silently corrupt lengths), finding 1 is a state-machine/lifetime bug a malicious or flaky AP connection sequence can expose, and finding 5 is a latent over-read in a helper whose own length contract is checked too late.

---

## Finding 1 — UHR OMP `status_work` survives disconnect; stale `links`/`acked` act on the next connection

**Score 3/5**

### Evidence (re-read confirmed)

The per-connection disconnect cleanup in `ieee80211_set_disassoc()` cancels every other per-connection hrtimer/delayed work and clears its state, in one place:

```c
4735:	memset(&sdata->u.mgd.ttlm_info, 0, sizeof(sdata->u.mgd.ttlm_info));
4737:	wiphy_hrtimer_work_cancel(sdata->local->hw.wiphy, &ifmgd->ttlm_work);
4739:	memset(&sdata->vif.neg_ttlm, 0, sizeof(sdata->vif.neg_ttlm));
4740:	wiphy_delayed_work_cancel(sdata->local->hw.wiphy,
4741:				  &ifmgd->neg_ttlm_timeout_work);
4743:	sdata->u.mgd.removed_links = 0;
4744:	wiphy_hrtimer_work_cancel(sdata->local->hw.wiphy,
4745:				  &sdata->u.mgd.ml_reconf_work);
4747:	wiphy_work_cancel(sdata->local->hw.wiphy,
4748:			  &ifmgd->teardown_ttlm_work);
...
4766:	ifmgd->uhr_omp.pending = 0;
4767:	ifmgd->uhr_omp.pending_init = 0;
```

`uhr_omp.status_work` is the odd one out: it is neither cancelled here nor is `uhr_omp.links` / `uhr_omp.acked` / `uhr_omp.dialog_token` cleared (only `pending`/`pending_init` are). The work is armed on TX status of the OMP request frame, with a potentially long delay:

```c
/* net/mac80211/status.c */
746:	sdata->u.mgd.uhr_omp.acked = acked;
754:	wiphy_hrtimer_work_queue(sdata->local->hw.wiphy,
755:				 &sdata->u.mgd.uhr_omp.status_work,
756:				 us_to_ktime(sdata->u.mgd.uhr_omp.timeout_us));
```

(`timeout_us` is set from the AP's UHR capability at `mlme.c:6229`; `ieee80211_uhr_capa_get_om_pu_to_us()` allows up to `128 << 10` TU ≈ 134 s.) The only cancellation in the tree is in `ieee80211_mgd_stop()` (`mlme.c:10904-10905`, interface down), not on disconnect.

When the stale timer eventually fires, `ieee80211_uhr_omp_req_status()` (`mlme.c:5088-5147`) trusts the leftover state:

```c
5090:	bool acked = sdata->u.mgd.uhr_omp.acked;
5091:	u16 links = sdata->u.mgd.uhr_omp.links;
5096:	if (!links)
5097:		return;
5099:	sdata->u.mgd.uhr_omp.links = 0;
5102:	if (!acked) {
5103:		sdata_dbg(sdata, "UHR OMP frame not ACKed - disconnect\n");
5104:		__ieee80211_disconnect(sdata);
5105:		return;
5106:	}
5108:	ap = sta_info_get(sdata, sdata->vif.cfg.ap_addr);
...
5126:		link_sta->uhr_usable_tx_width = IEEE80211_STA_RX_BW_MAX;
```

### Impact

- Disconnect + reconnect (or roam) within the OMP timeout window: the old timer fires during the *new* association.
  - `acked == false` (leftover): the new, healthy association is torn down with `__ieee80211_disconnect()` — a spurious disconnect with reason `WLAN_REASON_DISASSOC_DUE_TO_INACTIVITY`, reproducible by disconnect/reconnect churn against a DBE AP.
  - `acked == true` (leftover): `link_sta->uhr_usable_tx_width` is raised to `IEEE80211_STA_RX_BW_MAX` for the new AP's station (`mlme.c:5126-5127`) before any OMP handshake with that AP — DBE-wide TX may be enabled prematurely, and `pending_init` handling (`:5132-5137`) can even emit a fresh OMP request on the new connection from stale state.
- No-reconnect case is benign: `__ieee80211_disconnect()` returns early when `!ifmgd->associated` (`mlme.c:5045-5046`), and `sta_info_get()` returns NULL once the AP sta is gone. This bounds the impact to the reconnect window, but that window is wide (timeout up to ~2 minutes).

This is a lifetime/state bug of exactly the class the surrounding code guards against — every sibling per-connection work (`ttlm_work`, `neg_ttlm_timeout_work`, `ml_reconf_work`, `teardown_ttlm_work`, `tx_tspec_wk` at `:4725`) is cancelled in this same function. `uhr_omp` (feature added 2026-05, see duplicate log) was simply missed.

### Trigger / proof feasibility (honest)

Needs a UHR DBE-capable AP: station associated with DBE enabled (`link->u.mgd.conn.dbe_enabled`), OMP request sent (`ieee80211_send_uhr_omp_req_dbe()`, `mlme.c:1453+`, called at `:7202`/`:11197`), TX status acked/not-acked arming `status_work`, then disconnect and reconnect to an AP (same or different) before the timer expires, then wait for the timer.

With `mac80211_hwsim` in QEMU this is *constructible in principle* — two hwsim radios, one running a mac80211 AP with UHR/DBE capabilities in its beacon (the AP-side DBE handling is in this same tree, `mlme.c` AP OMP path), one as STA — but it depends on the 2026 hostapd/hwsim UHR plumbing being complete enough to advertise DBE and to roam quickly; I could not verify that from the allowed scope, and no kernel was built/run here. A cheaper deterministic proof for a submitter: a KUnit/KASAN-free functional test is hard; the practical proof is the code audit above plus a two-AP roam loop on hwsim watching for the spurious `UHR OMP frame not ACKed - disconnect` log line during the second association. Hence 3/5 despite the clean fix.

### Fix (suggested, one site)

In `ieee80211_set_disassoc()` next to the other cancellations (`mlme.c:~4766`):

```c
	wiphy_hrtimer_work_cancel(sdata->local->hw.wiphy,
				  &ifmgd->uhr_omp.status_work);
	ifmgd->uhr_omp.links = 0;
	ifmgd->uhr_omp.acked = false;
	ifmgd->uhr_omp.pending = 0;
	ifmgd->uhr_omp.pending_init = 0;
```

(Keep the existing `mgd_stop()` cancel as belt-and-braces for interface-down.)

---

## Finding 2 — IBSS/mesh user IE length truncated to `u8` (silent corruption of policy-legal input)

**Score 3/5**

### Evidence (re-read confirmed)

`NL80211_ATTR_IE` is validated as a blob of complete elements up to `IEEE80211_MAX_DATA_LEN` (2304):

```c
/* net/wireless/nl80211.c */
890:	[NL80211_ATTR_IE] = NLA_POLICY_VALIDATE_FN(NLA_BINARY,
891:						   validate_ie_attr,
892:						   IEEE80211_MAX_DATA_LEN),
```

But the IBSS parameter struct stores the length in a `u8` (`include/net/cfg80211.h:3579`: `u8 ssid_len, ie_len;` — read-only cross-reference), and `nl80211_join_ibss()` assigns without a range check:

```c
14090:	if (info->attrs[NL80211_ATTR_IE]) {
14091:		ibss.ie = nla_data(info->attrs[NL80211_ATTR_IE]);
14092:		ibss.ie_len = nla_len(info->attrs[NL80211_ATTR_IE]);   /* truncates mod 256 */
14093:	}
```

mac80211 then consistently uses the truncated length: `ieee80211_join_ibss()` copies it into `sdata->u.ibss.ie_len` (also `u8`, `net/mac80211/ieee80211_i.h:683`) via `kmemdup(params->ie, params->ie_len, ...)` (`net/mac80211/ibss.c:1760-1763`), and the probe-response/beacon builder sizes the frame with `ifibss->ie_len` and copies that many bytes (`ibss.c:68`, `:163-165`). So there is no OOB — alloc, copy and frame size all use the truncated value — but a 300-byte IE becomes 44 bytes, cutting an element in half, and a 256-byte IE becomes *empty*.

The mesh path has the same shape, one layer later: `nl80211_parse_mesh_setup()` accepts up to 2304 bytes into a `size_t setup->ie_len` (`nl80211.c:11071-11076`, policy at `:10888-10890`), `copy_mesh_setup()` faithfully `kmemdup()`s the full length (`net/mac80211/cfg.c:3444`) and then truncates on store:

```c
3449:	ifmsh->ie_len = setup->ie_len;   /* u8 in ieee80211_i.h:829 */
```

All mesh beacon/IE consumers (`mesh.c:360-368`, `:387`, `:980`) use the truncated `ifmsh->ie_len`, again consistently — silent data loss, plus a wasted full-size allocation in the mesh case.

### Impact

A privileged local client (`hostapd`/`wpa_supplicant`/test harness with CAP_NET_ADMIN — the normal nl80211 model) that supplies a >255-byte IBSS/mesh IE — perfectly legal per the netlink policy and `validate_ie_attr()` — gets a silently corrupted, possibly mid-element-truncated IE in its own beacons/probe responses. Interoperability failure that is very hard to debug from userspace (the command returns success). This is a validation/length-type bug, not a memory-safety bug; I am not claiming more.

### Trigger / proof feasibility (hwsim: good)

Fully deterministic with `mac80211_hwsim` in a QEMU guest, no special hardware features needed:

1. `phy0`: create IBSS interface, send raw-netlink `NL80211_CMD_JOIN_IBSS` (or `iw`-equivalent with a custom IE — raw netlink is easier) with `NL80211_ATTR_IE` = one valid vendor IE of total blob length e.g. 300 bytes (header+data). Command succeeds.
2. `phy1`: monitor-mode capture of phy0's beacon/probe response — IE is 44 bytes and ends mid-element; repeat with exactly 256 bytes and the IE vanishes entirely.

Mesh variant: `JOIN_MESH` with `NL80211_MESH_SETUP_IE` of 300 bytes on phy0, capture mesh beacons on phy1. Both need only root in the guest + hwsim, which is the standard kproof test setup. That determinism is why this scores 3/5 despite low severity.

### Fix (suggested)

Minimal, ABI-safe: reject instead of truncating — in `nl80211_join_ibss()` return `-EINVAL` when `nla_len(NL80211_ATTR_IE) > U8_MAX`, and likewise in `nl80211_parse_mesh_setup()` for `NL80211_MESH_SETUP_IE` (mac80211 mesh storage is `u8`). The more invasive alternative (widen `cfg80211_ibss_params.ie_len`, `ieee80211_if_ibss.ie_len`, `ieee80211_if_mesh.ie_len` to `size_t`/`u16`, as `cfg80211_connect_params.ie_len` already is) touches out-of-scope drivers; the reject-overflow form is the one-line-per-site fix a wireless maintainer is most likely to take, and matches how other `u8` length fields in `nl80211.c` are implicitly capped by their policies. Note the SSID lengths on the same paths are safe: policy caps `NL80211_ATTR_SSID` at `IEEE80211_MAX_SSID_LEN` (32).

---

## Finding 3 — Station `ext_capab_len` / `supported_channels_len` truncated to `u8`; policies have no maximum

**Score 2/5**

### Evidence (re-read confirmed)

```c
/* net/wireless/nl80211.c (nl80211_policy) */
1000:	[NL80211_ATTR_STA_EXT_CAPABILITY] = { .type = NLA_BINARY, },      /* no .len cap */
1019:	[NL80211_ATTR_STA_SUPPORTED_CHANNELS] = NLA_POLICY_MIN_LEN(2),    /* no max */
```

(Contrast `NL80211_ATTR_STA_SUPPORTED_OPER_CLASSES` at `:1024-1025`, correctly `NLA_POLICY_RANGE(..., 2, 253)`.)

The destination fields are `u8` (`station_parameters.ext_capab_len`, `.supported_channels_len`, `include/net/cfg80211.h:1936-1938`), and all three assignment sites truncate unchecked:

- `net/wireless/nl80211.c:9692-9693` (`nl80211_set_station`)
- `net/wireless/nl80211.c:9909-9910` (`nl80211_new_station`)
- `net/wireless/nl80211.c:9502-9510` (`nl80211_parse_sta_channel_info`, used by both of the above) — including the odd-length sanity check, which happens to remain correct only because truncation mod 256 preserves parity.

Downstream mac80211 consumers read only within the *truncated* length (`cfg.c:2839-2857` ext-capab byte 3/7 checks and `ieee80211_sta_set_max_amsdu_subframes()` at `sta_info.c:3645-3666`, tracepoints in `net/wireless/trace.h:906-957` allocate/copy the truncated length), so again: silent semantic corruption, not OOB. Example: a 264-byte ext-capab (byte 8 = max-MSDU-in-AMSDU MSB set) truncates to length 8, and `max_amsdu_subframes` silently loses the MSB; a 258-byte supported-channels list truncates to one tuple.

### Trigger / proof feasibility

Local CAP_NET_ADMIN `NEW_STATION` on a hwsim AP interface with a 264-byte `NL80211_ATTR_STA_EXT_CAPABILITY` where byte 8 carries the MSB, then observe `max_amsdu_subframes` via station dump/debugfs — indirect. The cleanest observable is the `rdev_add_station` tracepoint dynamic-array length (2 instead of 258 for supported-channels), capturable in a QEMU/hwsim guest with tracepoints enabled. Deterministic but fiddly to assert from outside; hence 2/5.

### Fix (suggested)

Cap the policies at the elementarium maximum, mirroring the oper-classes entry: `[NL80211_ATTR_STA_EXT_CAPABILITY] = NLA_POLICY_RANGE(NLA_BINARY, 0, U8_MAX)` (a `len = IEEE80211_MAX_DATA_LEN`-style cap would still overflow the `u8` fields) and `[NL80211_ATTR_STA_SUPPORTED_CHANNELS] = NLA_POLICY_RANGE(NLA_BINARY, 2, U8_MAX)`. Both attributes are single 802.11 elements whose on-air length field is itself `u8`, so 255 is the spec maximum, not an arbitrary restriction. Alternatively widen the two `station_parameters` fields — larger blast radius (every driver referencing them), not recommended for a fix patch.

---

## Finding 4 — AP HE capability element in beacon tail is not size-validated (HE op and EHT cap are)

**Score 2/5**

### Evidence (re-read confirmed)

`nl80211_calculate_ap_capabilities()` (used by `START_AP` and beacon update) extracts capabilities out of the userspace-supplied beacon tail:

```c
7154:	cap = cfg80211_find_ext_elem(WLAN_EID_EXT_HE_CAPABILITY, ies, ies_len);
7155:	if (cap) {
7156:		if (cap->datalen < sizeof(*params->he_cap) + 1) {
7157:			GENL_SET_ERR_MSG(info, "bad HE capability in beacon");
7158:			return -EINVAL;
7159:		}
7160:		params->he_cap = (void *)(cap->data + 1);
7161:	}
```

Only the fixed part (+ ext-ID byte) is checked. The HE capability element is variable-length: `ieee80211_he_capa_size_ok()` additionally requires the Tx/Rx MCS-NSS field implied by `phy_cap_info[0]` (4/8/12 bytes) and, if `IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT`, a PPE byte + PPE field. The neighbouring code in the *same function* does this properly for EHT (`ieee80211_eht_capa_size_ok(...)`, `:7166-7171`), and `nl80211_calculate_ap_operation()` does it properly for HE *operation* (`ieee80211_he_oper_size()`, `:6814-6825`). The nl80211 attribute path for station HE caps also validates (`validate_he_capa()` → `ieee80211_he_capa_size_ok()`, `:391-398`), as does the over-the-air parser (`net/mac80211/parse.c:98-101`). The AP-beacon-tail path is the one place that doesn't.

`params->he_cap` (`struct cfg80211_ap_settings`, `include/net/cfg80211.h:1617` — "`HE capabilities (or %NULL if HE isn't enabled)`", no length field) is then handed to drivers/mac80211 on a contract of validity. In-tree mac80211 AP code reads only fixed fields (`cfg.c:1837-1853`: `phy_cap_info[1..4]`), so no in-tree OOB was found — but the kernel is accepting and transmitting a malformed HE capability IE of its own making, setting `he_support` from the fixed part, and passing a pointer to a truncated variable-length structure to every driver. A beacon tail with `phy_cap_info[0]` claiming 160 MHz + 80+80 MHz and PPE present, but `datalen` of just `sizeof(he_cap_elem)+1`, passes and is put on air verbatim.

### Trigger / proof feasibility (hwsim: good)

Local CAP_NET_ADMIN `START_AP` on a hwsim AP radio with a beacon tail containing: a valid HE operation element (required, otherwise `:7174` rejects for he_cap/he_oper mismatch) plus the truncated HE capability element above. Today: `START_AP` succeeds and a monitor phy captures the malformed HE cap IE on air; a peer hwsim STA will (correctly, via `parse.c`) refuse to treat it as HE. After the fix: `START_AP` fails with `EINVAL`/"bad HE capability in beacon" before going on air. Deterministic, hwsim-only, no assertion about internal state needed — the cleanest proof of the four nl80211 findings, but impact is validation-consistency/interop, hence 2/5.

### Fix (suggested)

Mirror the EHT check three lines below:

```c
-		if (cap->datalen < sizeof(*params->he_cap) + 1) {
+		if (cap->datalen < sizeof(*params->he_cap) + 1 ||
+		    !ieee80211_he_capa_size_ok(cap->data + 1, cap->datalen - 1)) {
```

(HT/VHT caps in the same function need no such check — they are fixed-size and `datalen >= sizeof(...)` at `:7138`/`:7147` is complete.)

---

## Finding 5 — HE capability PPE header byte read before the length check in `_ieee80211_he_cap_ie_to_sta_he_cap()`

**Score 2/5**

### Evidence (re-read confirmed)

```c
/* net/mac80211/he.c */
136:	/* Make sure size is OK */
137:	mcs_nss_size = ieee80211_he_mcs_nss_size(he_cap_ie_elem);
138:	he_ppe_size =
139:		ieee80211_he_ppe_size(he_cap_ie[sizeof(he_cap->he_cap_elem) +
140:						mcs_nss_size],
141:				      he_cap_ie_elem->phy_cap_info);
142:	he_total_size = sizeof(he_cap->he_cap_elem) + mcs_nss_size +
143:			he_ppe_size;
144:	if (he_cap_len < he_total_size)
145:		return;
```

The byte at offset `sizeof(he_cap_elem) + mcs_nss_size` is dereferenced (argument evaluation) before any check that `he_cap_len` covers it. `ieee80211_he_ppe_size()` returns 0 without using the byte when the PPE-present bit is clear — so for a legal element of exactly fixed+MCS/NSS length with PPE absent, the load reads one byte past the logical element and discards it. The twin EHT function does this in the correct order, checking `eht_cap_len < eht_total_size + sizeof(u16)` before `get_unaligned_le16()` (`net/mac80211/eht.c:44-47`), and `ieee80211_he_capa_size_ok()` itself checks `len < needed + 1` before reading the PPE byte in the header helper.

Honest reachability: every in-tree caller I audited pre-validates with `ieee80211_he_capa_size_ok()` — the over-the-air parser (`parse.c:98`), the nl80211 station attribute policy (`validate_he_capa`), and via them the `mlme.c:6164`, `mesh_plink.c:463` and `cfg.c:2695` call sites. The buffer is an skb or a defragmentation scratch buffer with slack, so this is a one-byte over-read of the *logical* element, almost certainly inside the allocation and not KASAN-reported. It is nevertheless a real ordering bug in a helper that takes an explicit length parameter: the function does not honour its own contract for a short buffer, and any future caller trusting `he_cap_len` alone (the parameter exists precisely for that) gets an OOB read. Submitters should present it exactly that way — latent/defense-in-depth, in the same commit or series as Finding 4 — not as a demonstrated crash.

### Fix (suggested)

```c
	mcs_nss_size = ieee80211_he_mcs_nss_size(he_cap_ie_elem);
	he_total_size = sizeof(he_cap->he_cap_elem) + mcs_nss_size;
	if (he_cap_len < he_total_size)
		return;
	he_ppe_size = 0;
	if (he_cap_ie_elem->phy_cap_info[6] &
	    IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT) {
		if (he_cap_len < he_total_size + 1)
			return;
		he_ppe_size = ieee80211_he_ppe_size(
			he_cap_ie[he_total_size], he_cap_ie_elem->phy_cap_info);
		he_total_size += he_ppe_size;
		if (he_cap_len < he_total_size)
			return;
	}
```

…or, equivalently and more simply, call `ieee80211_he_capa_size_ok(he_cap_ie, he_cap_len)` at the top and bail if false — that duplicates the MCS/NSS+PPE accounting in one place, which is the point.

---

## Areas audited and found guarded (negative results)

To bound the negative space (all in-scope):

- **HT/VHT capability ingestion** (`net/mac80211/ht.c`, `vht.c`): MCS-map intersections are index-bounded (`ht.c:226-239`, `vht.c:249-285`), VHT `rx_mcs_map == 0xFFFF` workaround present (`vht.c:296-302`); peer buffers arrive via `parse.c` fixed-size checks (`parse.c:500-526`) or exact-len-warn nl80211 policies whose *minimum* is enforced (`lib/nlattr` semantics: too-long warns, too-short rejects) with fixed-size `memcpy`s at `nl80211.c:13731-13801`, `:14628-14667`.
- **EHT/UHR/S1G capability ingestion**: `eht.c` length-checks before the PPE read and caps `eht_ppe_size` at the destination size (`:44-59`); `parse.c` gates UHR/EHT caps behind `*_capa_size_ok()` (`:141-146`, `:225-228`); `ieee80211_uhr_cap_ie_to_sta_uhr_cap()` (`uhr.c:11-27`) and `ieee80211_s1g_cap_to_sta_s1g_cap()` (`s1g.c:194-218`) copy only fixed-size fields whose callers (nl80211 exact-len policies, `parse.c:780-784`) guarantee them; S1G TWT action frames are length-gated in `rx.c:3582-3602` before `s1g.c` touches `twt->length`.
- **Element/MLE/RNR parsing in `net/wireless/scan.c`**: `cfg80211_defragment_element()` bounds-checks the first and every fragment element against the IE buffer (`:2679-2736`); `cfg80211_defrag_mle()` is safe because `ieee80211_mle_size_ok()` bounds `common_len` before `ieee80211_mle_common_size()` is trusted (`:2787-2789`); per-STA-profile field accesses are preceded by `ieee80211_mle_basic_sta_prof_size_ok()` + present-bit checks (`:3098-3135`); `cfg80211_iter_rnr()` validates `count*length` against the element tail before invoking callbacks (`:660-694`); `cfg80211_chandef_add_npca/add_dbe` (`net/wireless/chan.c:566-739`) validate the resulting chandef, and AP-supplied HT/VHT/HE/EHT operation elements are chandef-validated in `mlme.c:188-537` before use.
- **nl80211 scan/sched-scan/crypto/QoS parsers**: `struct_size`/`array_size`/`size_add` accounting (`nl80211.c:11808-11815`, `:12221-12228`), cipher/AKM suite counts checked against fixed arrays before `memcpy` (`:13473-13523`), QoS-map length capped by policy range 16–58 fitting its `u8` local (`:18822-18847`), `validate_supported_selectors()`'s `u8` length is safe because its policy caps the attribute at `NL80211_MAX_SUPP_SELECTORS` = 128 (`:400-413`, `:1162-1164`).
- **Reference/lifetime paths checked and found correct**: MBSSID `tx_wdev` netdev reference (`nl80211.c:6636-6666` + caller put at `:7663-7666`, including the `-ENOLINK` early return), station VLAN netdev reference (taken last, put on all exits, `:10102-10105`, `:10171-10172`, `:9768-9792`), `sta->sta.nan_sched` replacement under wiphy lock with revert-on-driver-error (`nan.c:724-743`) and free in `__sta_info_destroy_part1()` (`sta_info.c:1326-1339`), ML-reconf response count multiplication (`mlme.c:11015-11066`, `u8` count cannot overflow the integer product, and `len` is decremented in lockstep).

---

## Duplicate-search log (hard gate)

Per finalist, via web mirrors. **No merged duplicate was found for any finalist. Unmerged lore/PatchWork status is UNVERIFIED** — re-check on lore from a non-bot-blocked host before submitting; if a duplicate series exists there, drop or fold into it.

| Query / target | Mirror | Result / verdict |
|---|---|---|
| Finding 5 (he.c PPE order) + Finding 4 (AP HE cap validation): `repo:torvalds/linux he_cap_ie_to_sta_he_cap` (GitHub commit search — searches commit *messages*, not diffs) | `api.github.com/search/commits` | 4 hits, all sampled and **different**: `b5b5ffa9` (2026-03, NAN: drop sband arg from HE/HT cap conversion), `40a27ea0` (2022, MLO-aware conversion), an unrelated mwifiex event-bounds fix, a 2023 merge tag. No PPE-order or AP-validation fix. **No merged duplicate.** |
| Finding 4: `repo:torvalds/linux nl80211_calculate_ap_capabilities` | GitHub commit search | 0 hits (no commit message mentions the function). Weak-negative only — message search cannot see diff-only changes; combined with the function still being unvalidated at HEAD, treated as no evidence of a merged fix. |
| Finding 1: `repo:torvalds/linux uhr_omp` | GitHub commit search | 2 hits, both *feature* commits that introduced the code and are already in this tree: `d3ea2227` (2026-05-29, "parse and apply UHR DBE channel") and `14b1a855` (2026-05-29, "AP: handle DBE for clients"). Neither touches disconnect cancellation. This also confirms the likely birthplace of the omission. **No duplicate.** |
| Finding 2: `repo:torvalds/linux "join_ibss" ie_len` | GitHub commit search | 0 hits. **No merged duplicate.** |
| Finding 3: `repo:torvalds/linux ext_capab` ; `repo:torvalds/linux "STA_SUPPORTED_CHANNELS"` | GitHub commit search | 3 hits for `ext_capab`, all unrelated (`d676e013` iwlwifi dynamic iftype ext-capa 2025, `b98fb44f` TDLS wider-BW bits 2015, a staging `-Wunused` cleanup); 0 hits for the quoted attribute. **No merged duplicate.** |
| All findings: `*_he_cap_ie_to_sta_he_cap* fix`, `nl80211_calculate_ap_capabilities HE`, `uhr_omp status_work cancel disconnect`, `ibss ie_len u8 truncation` (4 queries) | built-in `websearch` tool | **Failed**: HTTP 402 for every query (service unreachable). |
| All findings: lore.kernel.org search, patchwork.kernel.org linux-wireless search | lore / patchwork (webfetch) | **Unreachable**: Anubis bot-wall ("Making sure you're not a bot!") on both → **UNVERIFIED** for unmerged posts. |
| All findings: open wireless bugs list | `syzkaller.appspot.com/upstream/s/wireless` (fetched directly) | Fetched portion inspected (titles include `reg_todo`/`reg_check_chans_work` hangs, `wiphy_register` hung, `mac80211_hwsim_sta_rc_update` WARNING, `__iterate_interfaces` GPF, …) — none matches HE-cap parsing, UHR OMP lifetime, IBSS/mesh IE length, or station ext-capab/channels. List was truncated in fetch → **partial, UNVERIFIED** beyond the fetched portion. |

Net: Findings 1–5 are unsubmitted as far as merged history (GitHub/kernel.org mirror) shows. Findings 4+5 belong in one series (same HE-capability validation theme, `wifi: cfg80211: validate HE capabilities in AP beacon` + `wifi: mac80211: check HE cap length before reading PPE header`); Findings 2 and 3 are both "reject >255 instead of truncating into u8" nl80211 validation patches and could be folded into one `wifi: cfg80211: reject over-long attributes that truncate into u8 fields` if the maintainer prefers, but separate per-attribute patches are easier to review/backport. Finding 1 is a standalone `wifi: mac80211: cancel UHR OMP status work on disconnect`.

## Submission sketch

- Patch 1 (Finding 1): `wifi: mac80211: cancel UHR OMP status work on disconnect` — cancel + clear `links`/`acked` in `ieee80211_set_disassoc()` (`mlme.c:4766`). No Fixes tag derivable from this shallow tree; `d3ea2227` ("parse and apply UHR DBE channel", per duplicate log) is the likely neighbourhood — confirm from full history before posting.
- Patch 2 (Findings 4+5): validate HE cap with `ieee80211_he_capa_size_ok()` in `nl80211_calculate_ap_capabilities()` (`nl80211.c:7156`) and order the length check before the PPE read in `_ieee80211_he_cap_ie_to_sta_he_cap()` (`he.c:137-144`).
- Patch 3 (Finding 2): `-EINVAL` on `ie_len > U8_MAX` in `nl80211_join_ibss()` (`nl80211.c:14092`) and on mesh-setup IE in `nl80211_parse_mesh_setup()` (`nl80211.c:11075`), or widen the three `u8 ie_len` fields — maintainer's choice, reject-first is presented here.
- Patch 4 (Finding 3): cap `NL80211_ATTR_STA_EXT_CAPABILITY` and `NL80211_ATTR_STA_SUPPORTED_CHANNELS` policies at 255 (`nl80211.c:1000`, `:1019`).

*No kernel files were modified. This file is the only output written.*
