# Intel NIC hunt — findings5/intel-nic-hunt.md

- Date: 2026-12-14
- Kernel tree: `linux/` at HEAD `36727e33dc6a7655d52370afb22696a0b418d70c`
  ("myri10ge: fix arm64 build error", 2026-12-07). Tree is a shallow
  checkout (~1 commit), so no history/blame was available; all findings
  are from static audit of the current tree only.
- Scope (exclusive): `drivers/net/ethernet/intel/{e1000e,igc,ixgbe,i40e,ice,e1000,fm10k}`
- Task constraints honoured: kernel read-only (nothing under `linux/`
  modified), no build/run/commit/push, PCI BAR-type class excluded,
  this file is the only deliverable written.
- QEMU honesty: QEMU emulates e1000 (82540EM) and e1000e (82574L) (and
  igb in newer versions). It does **not** emulate i40e (X710/XL710),
  ice (E810), ixgbe (82599/X550/E610) or fm10k. None of the finalists
  below is QEMU-reproducible; F1 needs real i40e hardware (or an AQ-
  faithful fake), F2–F5 need real hardware with a buggy/inconsistent
  firmware or a fake-device harness (syzbot style). No runtime testing
  was done (also prohibited by the task).

## Hard gate: duplicate search (lore / PatchWork / syzbot) — UNVERIFIED

Per-finalist web dedup was attempted on 2026-12-14 via every channel
available in this environment. **All channels were unreachable**, so
every finalist below is marked **UNVERIFIED** for duplicates. This
report does *not* claim "no duplicate found"; a reachable-channel
re-check is required before submitting any of these.

Attempts made (same result class for each query):

| Channel | Query / URL | Result |
|---|---|---|
| `websearch` tool | `lore.kernel.org i40e_nvmupd_get_aq_result NULL nvm_buff`; `"i40e_nvmupd_get_aq_result" patch`; `syzbot i40e nvmupd get_aq_result crash`; `"ice_get_pkg_info" count patch lore` | all failed: `HTTP 402` |
| lore.kernel.org | `https://lore.kernel.org/all/?q=i40e_nvmupd_get_aq_result` | Anubis bot wall ("Making sure you're not a bot!") |
| PatchWork | `https://patchwork.kernel.org/api/patch/?q=i40e_nvmupd_get_aq_result` and `?q=ice_parse_dev_caps` | same Anubis bot wall |
| DuckDuckGo HTML | `"i40e_nvmupd_get_aq_result"`, `"ice_parse_dev_caps" cap_count patch` | bot captcha ("bots use DuckDuckGo too") |
| Bing | `site:lore.kernel.org i40e_nvmupd get_aq_result` | returned unrelated generic results (Chrome Web Store etc.), no usable lore hits |
| syzkaller dashboard | `https://syzkaller.appspot.com/dashboard/tag/KASAN/issues` | HTTP 404 |

Verdict for every finalist: **dedup UNVERIFIED (search infrastructure
unreachable), not "clean"**. Scores below already discount for this.

## Finalists

### F1 — i40e NVMUpdate `GET_AQ_RESULT` dereferences NULL / unallocated `nvm_buff` (user-triggerable) — 4/5

**Locations (re-read and confirmed):**

- `drivers/net/ethernet/intel/i40e/i40e_nvm.c:1079-1137`
  (`i40e_nvmupd_get_aq_result`), copy at `:1123-1133`
- `drivers/net/ethernet/intel/i40e/i40e_nvm.c:995-1068`
  (`i40e_nvmupd_exec_aq`) — the *only* place `hw->nvm_buff.va` is allocated
  (`:1031-1043`, `i40e_allocate_virt_mem(..., hw->aq.asq_buf_size)`)
- `drivers/net/ethernet/intel/i40e/i40e_nvm.c:1193-1202` (INIT-state
  `READ_SA`) and `:1293-1295` (INIT-state `GET_AQ_RESULT`) — both allowed
  in `I40E_NVMUPD_STATE_INIT`, no ordering enforced between them
- `drivers/net/ethernet/intel/i40e/i40e_adminq.c:848-849` (driver sets
  `desc_on_ring->datalen = buff_size`) and `:922-923`
  (`*details->wb_desc = *desc_on_ring` — unconditional)
- Entry: `drivers/net/ethernet/intel/i40e/i40e_ethtool.c:1870-1881`
  (NVMUpdate path of `i40e_get_eeprom`); `cmd` overlays
  `ethtool_eeprom` (`i40e_nvm_access`, `i40e_type.h:354-360`):
  `command`=cmd(0xB=`I40E_NVM_READ`, `i40e_type.h:330`),
  `config`=magic (low byte module, bits 8–11 transaction
  `I40E_NVM_TRANS_SHIFT=8` `:335`, upper 16 bits must equal device_id),
  `offset`, `data_size`=len (validated 1..4096 at `i40e_nvm.c:793`)

**Bug.** `i40e_nvmupd_get_aq_result()` bounds its copy only by
`aq_total_len = sizeof(desc) + le16(hw->nvm_wb_desc.datalen)` (`:1091`)
and then copies the "data" part from `hw->nvm_buff.va` (`:1123`,
`:1125`, `:1133`) with **no check that `nvm_buff.va` was ever
allocated, nor that the copy stays inside the allocation**.

`hw->nvm_wb_desc.datalen` is not exclusive to `EXEC_AQ`: every
NVMUpdate read/write also passes `wb_desc = &hw->nvm_wb_desc`
(e.g. `i40e_nvmupd_nvm_read`, `i40e_nvm.c:969`), and
`i40e_asq_send_command()` unconditionally copies the (driver-posted,
`datalen = buff_size`) descriptor back into it
(`i40e_adminq.c:922-923`). So a plain standalone read primes
`nvm_wb_desc.datalen` without ever allocating `nvm_buff`.

**Trigger (privileged user, crafted ETHTOOL_GEEPROM ioctl; the
NVMUpdate tool encoding is exactly this overlay):**

1. `READ_SA`: `command=I40E_NVM_READ(0xB)`,
   `transaction=I40E_NVM_SA(0x3)` (`i40e_type.h:343-345`), a valid
   module/offset, `data_size=512`. Stays in INIT state
   (`i40e_nvm.c:1193-1202`); on completion
   `nvm_wb_desc.datalen == 512` (driver-set at `i40e_adminq.c:849`,
   echoed by FW as bytes transferred on success).
2. `GET_AQ_RESULT`: `command=0xB`, `transaction=I40E_NVM_EXEC(0xf)`,
   `module=0` (→ `I40E_NVMUPD_GET_AQ_RESULT`, `i40e_nvm.c:815-820`),
   `offset=0`, `data_size=512`. `aq_total_len = 32+512`, checks at
   `:1094`/`:1102` pass, first copy takes the 32-byte descriptor
   (`:1118-1119`), then `remainder=480 > 0` →
   `memcpy(bytes, hw->nvm_buff.va /* NULL */, 480)` at `:1133`.
   Kernel NULL-deref panic. (`offset >= 32` variant dereferences
   `NULL + (offset-32)` at `:1125` — equally fatal.)

Also, if `nvm_buff` *was* allocated by a prior exec (4096 bytes,
`I40E_MAX_AQ_BUF_SIZE`, `i40e.h:44`) but `nvm_wb_desc.datalen` was
then re-primed by a plain read, the same code can be made to copy
from `va + cmd->offset - 32` with length bounded only by the
descriptor `datalen` field, i.e. an out-of-bounds kernel read whose
result is copied to userspace by the ethtool core
(`net/ethtool/ioctl.c:2011,2020`).

**Sibling in the same state machine (include in the same fix series):**
`i40e_nvmupd_get_aq_event()` (`i40e_nvm.c:1148-1171`) does
`memcpy(bytes, &hw->nvm_aq_event_desc, cmd->data_size)` (`:1168`) with
length trimmed only by `sizeof(desc) + le16(nvm_aq_event_desc.datalen)`
(`:1158`). `nvm_aq_event_desc` is a single 32-byte descriptor embedded
in `struct i40e_hw` (`i40e_type.h:560`), immediately followed by
`nvm_buff` (kernel VA + DMA addr, `:561`) and other `hw` fields — a
FW event with `datalen > 0` makes this copy struct fields (including
pointers) beyond the descriptor into the userspace-visible buffer.
Needs a FW event with non-zero datalen, so it is secondary to the
NULL-deref above.

**Fix sketch.** In `i40e_nvmupd_get_aq_result()`: require
`hw->nvm_buff.va` non-NULL when `remainder > 0`, clamp
`cmd->offset`/`data_size` to the actual `nvm_buff` allocation size
(`hw->aq.asq_buf_size`, or store the allocated/valid length), and
return `-EINVAL`/`-ENODATA` otherwise; apply the analogous
`sizeof(nvm_aq_event_desc)` clamp in `i40e_nvmupd_get_aq_event()`.

**Score: 4/5.** Deterministic, user-triggerable with real hardware
(no lying firmware needed beyond normal AQ writeback), tiny fix.
Discounted for: requires CAP_NET_ADMIN-class caller, legacy
NVMUpdate path, dedup UNVERIFIED, and the (small) assumption that FW
writeback preserves/echoes `datalen` on a successful READ_SA (the
driver-set value is copied back regardless of completion status at
`i40e_adminq.c:923`, which makes priming even more robust).

### F2 — ice: FW capability-list `count` iterated without clamping to the 4 KiB buffer — 3/5

**Locations (confirmed):**

- Parsers: `drivers/net/ethernet/intel/ice/ice_common.c:2682`
  (`ice_parse_func_caps`: `for (i = 0; i < cap_count; i++) cap_resp[i]…`)
  and `:2945` (`ice_parse_dev_caps`, same pattern)
- Count source: `ice_common.c:3104-3105` in `ice_aq_list_caps()` —
  `*cap_count = le32_to_cpu(cmd->count)` (FW-written AQ descriptor field)
- Buffer: `kzalloc(ICE_AQ_MAX_BUF_LEN)` = 4096 bytes at `:3125` and
  `:3159` (`ICE_AQ_MAX_BUF_LEN 4096`, `ice_controlq.h:10`) → at most
  256 `libie_aqc_list_caps_elem` entries fit

**Bug/trigger.** `ice_discover_dev_caps()`/`ice_discover_func_caps()`
only parse on AQ success (`:3137`, `:3171`), but a firmware (or fake
device) that returns success with `count > 256` makes the parsers read
past the 4 KiB heap allocation (`cap_resp[i]` for i ≥ 256) during
probe — heap OOB read, values then also stored into `hw->dev_caps` /
`func_caps`. Honest FW should return `AQ_RC_ENOMEM` instead when the
list does not fit, which is why this is a firmware-consistency bug
rather than a pure userspace one.

**Fix sketch.** Clamp in `ice_aq_list_caps()` (or at both call sites):
` *cap_count = min_t(u32, le32_to_cpu(cmd->count),
                     buf_size / sizeof(struct libie_aqc_list_caps_elem))`.

**Score: 3/5.** Clear, one-line-class fix in an actively maintained
driver; discounted because it needs inconsistent/buggy FW (success +
oversized count) or a fake device, and dedup is UNVERIFIED.

### F3 — ixgbe (E610): same unbounded FW capability `count` — 3/5

**Locations (confirmed):**

- Parsers: `drivers/net/ethernet/intel/ixgbe/ixgbe_e610.c:722`
  (`ixgbe_parse_dev_caps`) and `:825` (`ixgbe_parse_func_caps`)
- Count source: `:882-883` in `ixgbe_aci_list_caps()` —
  `*cap_count = le32_to_cpu(cmd->count)`
- Buffer: `kzalloc(IXGBE_ACI_MAX_BUFFER_SIZE)` = 4096
  (`ixgbe_type_e610.h:128`) at `:905` and `:944`; at most 256 entries fit

**Bug/trigger/fix:** identical in structure to F2 — success status
with `count` larger than the 4 KiB buffer capacity → heap OOB read in
`cap_resp[i]` during `ixgbe_discover_dev_caps()` /
`ixgbe_discover_func_caps()` (`:920`, `:959`). Clamp `cap_count` to
`buf_size / sizeof(elem)` in `ixgbe_aci_list_caps()`.

**Score: 3/5.** Same rationale as F2 (newer E610 code path in ixgbe,
maintainers have been taking FW-parsing validation fixes; still
needs inconsistent FW/fake device, dedup UNVERIFIED).

### F4 — i40e: same unbounded FW capability `count` in discover-caps — 2/5

**Locations (confirmed):**

- Parser: `drivers/net/ethernet/intel/i40e/i40e_common.c:2666`
  (`i40e_parse_discover_capabilities`: `for (i = 0; i < cap_count; i++, cap++)`)
- Count source: `:2924` — `le32_to_cpu(cmd->count)` passed straight in
  (parse is skipped on error status, `:2921-2922`)
- Buffer: `i40e_main.c:10462` — initially only
  `40 * sizeof(struct libie_aqc_list_caps_elem)` bytes; on
  `AQ_RC_ENOMEM` it retries once with `buf_len = data_size`
  (`:10475-10477`, `data_size` = FW descriptor `datalen`, u16)

**Bug/trigger/fix:** as F2/F3 — success with `count` exceeding
`buf_len / sizeof(elem)` reads past `cap_buf` during probe. Clamp
`cap_count` against `buff_size` inside
`i40e_aq_discover_capabilities()` before parsing.

**Score: 2/5.** Same flaw, but legacy driver and the ENOMEM-retry
with FW-supplied size already steers honest-but-large lists into a
bigger buffer; exploitation needs FW returning success with a count
inconsistent with the transferred length (fake/buggy FW), dedup
UNVERIFIED.

### F5 — ice: FW package-info `count` iterated past a 4-entry stack buffer — 3/5

**Locations (confirmed):**

- `drivers/net/ethernet/intel/ice/ice_ddp.c:2000`
  (`ice_get_pkg_info`: `for (i = 0; i < le32_to_cpu(pkg_info->count); i++)`
  … `pkg_info->pkg_info[i]` at `:2005-2026`) and `:2069`
  (`ice_chk_pkg_compat`, `pkg->pkg_info[i]` at `:2071-2083`)
- Buffers: `DEFINE_RAW_FLEX(..., ICE_PKG_CNT)` at `:1992-1993` and
  `:2044-2045`; `ICE_PKG_CNT 4` (`ice_ddp.h:19`)
- Response format: `struct ice_aqc_get_pkg_info_resp { __le32 count;
  struct ice_aqc_get_pkg_info pkg_info[]; }` (`ice_adminq_cmd.h:2203-2206`),
  fetched by `ice_aq_get_pkg_info_list()` (`ice_ddp.c:1686-1695`)

**Bug/trigger.** The driver requests space for exactly 4 entries, but
both loops trust the FW-supplied `count` (u32, first field of the
response). If FW reports more than 4 packages — plausible even with
honest FW if the device stores >4 DDP packages and `count` is the
*total* rather than the *transferred* number, and trivially with a
buggy/fake FW — the loops read `pkg_info[i]` beyond the 4-entry
**stack** flex array, walking up the stack with i until the count is
exhausted or a guard page is hit.

**Fix sketch.** Bound both loops:
`count = min_t(u32, le32_to_cpu(...->count), ICE_PKG_CNT)`.

**Score: 3/5.** Stack OOB read with a plausible honest-FW trigger
(count = total packages > buffer capacity); discounted because the
read stays in/near stack pages (crash/DoS, garbage caps rather than a
clean userspace-triggerable primitive), and dedup is UNVERIFIED.

## Investigated and rejected (do not submit)

| Area checked | Why it is not a bug |
|---|---|
| e1000e/igc/ixgbe/e1000 `set_eeprom` heap overflow (`e1000e/ethtool.c:548`, `igc/igc_ethtool.c:506`, `ixgbe/ixgbe_ethtool.c:1089`, `e1000/e1000_ethtool.c:466`) — fixed `max_len` alloc then `memcpy(ptr, bytes, eeprom->len)` | Dead: ethtool core validates before calling — offset+len wrap check and `offset+len <= get_eeprom_len(dev)`, PAGE_SIZE chunking (`net/ethtool/ioctl.c:2067-2092`); get path likewise (`:1998-2026`). Unaligned-edge arithmetic then fits exactly. |
| i40e NVMUpdate `data_size` overflow in read/write/exec | `data_size` validated 1..4096 (`i40e_nvm.c:793`); `exec_aq` memcpy bounded by `data_size - desc_len ≤ 4064` into a 4096-byte `nvm_buff`, and oversized AQ `buff_size` rejected in `i40e_asq_send_command` (`i40e_adminq.c:806-813`). Only `get_aq_result`/`get_aq_event` (F1) lack the analogous checks. |
| Per-queue coalesce queue-index:int wrap in ice/i40e (`ice_ethtool.c:4355`, `i40e_ethtool.c:3128`) | Dead: ethtool core iterates a bitmap bounded by `MAX_NUM_QUEUE` (`net/ethtool/ioctl.c:3049,3086`), so `q_num` reaching the driver is small; handlers also range-check. |
| ice `set_channels` int overflow (`ice_ethtool.c:3922-3923`) | Wrapping `combined+rx/tx` lands negative/small and is rejected by the `< numtc` checks (`:3925-3934`) before use. |
| igc/ixgbe rxnfc `ring_cookie`/`location`, RSS indir (`igc_ethtool.c:1367,1392,1550`; `ixgbe_ethtool.c:2965-2970,2981,3287`; fm10k RETA `fm10k_ethtool.c:1018-1022`) | Validated against queue/rule counts before use. (Minor functional nit noted, not scored: `igc_ethtool_init_nfc_rule` overwrites `match_flags` instead of `\|=` for EtherType at `igc_ethtool.c:1240` — functional only, no memory impact.) |
| e1000e/igc/ixgbe/fm10k `set_ringparam`, fm10k `set_channels`/`set_coalesce` | Counts clamped/aligned to driver min/max before allocation; channel counts checked against HW maxima. |
| ixgbe `word_size = BIT(eeprom_size + shift)` (`ixgbe_common.c:887-888`, mask `0x7800` → shift ≤15) stored in `u16` (`ixgbe_type.h:3638`) | Truncation needs a crafted/corrupt EEC register via fake hardware; no userspace path. Not scored. |
| fm10k mailbox/TLV parsing, ice DDP package parsing (`ice_ddp.c:34-74`) | Spot-checked: TLV/msg-size validation present; `ice_verify_pkg()` bounds segment array and every segment against the package length. No finalist taken from these. |
| ixgbe debugfs `reg_ops`/`netdev_ops` (`ixgbe_debugfs.c:62,145`) | Root-only (0600) global-buffer debug hooks by design; not a credible mergeable bug report. |

## Summary table

| ID | Driver | Location | Class | Trigger needs | Score /5 | Dedup |
|---|---|---|---|---|---|---|
| F1 | i40e | `i40e_nvm.c:1123-1133` (+`:1168`) | NULL deref / OOB read, user-triggerable | CAP_NET_ADMIN + real i40e | 4 | UNVERIFIED |
| F5 | ice | `ice_ddp.c:2000,2069` | stack OOB read (FW count) | FW count > 4 (maybe honest) | 3 | UNVERIFIED |
| F2 | ice | `ice_common.c:2682,2945` | heap OOB read (FW count) | inconsistent FW / fake dev | 3 | UNVERIFIED |
| F3 | ixgbe | `ixgbe_e610.c:722,825` | heap OOB read (FW count) | inconsistent FW / fake dev | 3 | UNVERIFIED |
| F4 | i40e | `i40e_common.c:2666` | heap OOB read (FW count) | inconsistent FW / fake dev | 2 | UNVERIFIED |

Recommended submission order if dedup re-check (with reachable
lore/PatchWork/syzbot) comes back clean: F1 first (only
userspace-triggerable, real-hardware issue), then F5, then the
list-caps clamp family F2/F3/F4 (one small patch per driver; F2+F3
could go as one series, F4 separately for the legacy i40e driver).
