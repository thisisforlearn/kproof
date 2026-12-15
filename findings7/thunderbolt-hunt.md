# Thunderbolt core hunt — findings7 (2026-12-15)

Scope audited (exclusive): `drivers/thunderbolt/{switch,tunnel,xdomain,icm,domain}.c`
Tree: `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07, shallow single-commit checkout).
All line numbers below were re-read and confirmed in this tree on 2026-12-15.

## Proof feasibility (applies to all candidates)

There is no usable QEMU model for an Intel Thunderbolt NHI host controller
(ICM firmware mailbox + control ring + a peer host), and syzbot's QEMU
configs therefore cannot exercise these paths. Real proof needs physical
Thunderbolt hardware: a Falcon Ridge/Alpine Ridge ICM host for TB-ICM-2/3,
and two hosts cabled host-to-host (with a patched peer stack) for TB-XD-1.
Userspace model harnesses of the pure parsing loops are feasible for
TB-ICM-2/3 but are not kernel reproducers. Scores below include this.

## Duplicate search (HARD GATE)

All three external sources were blocked/inconclusive on 2026-12-15, so every
candidate is **UNVERIFIED for duplicates** (not claimed novel):

| Source | Attempt | Result |
|---|---|---|
| lore.kernel.org | `https://lore.kernel.org/all/?q=tb_xdp_properties_request+data_length` | Anubis bot-check page, no search results returned |
| PatchWork | `patchwork.kernel.org/api/projects/`, `/project/linux-thunderbolt/list/` | Anubis bot-check page |
| web search tool | 3 queries (function names + thunderbolt) | HTTP 402 failure on all queries |
| syzbot | dashboard reachable; `/upstream/s/thunderbolt` | HTTP 400; filtered query redirected to sign-in — inconclusive |
| local git history | `git log -- drivers/thunderbolt/...` | Shallow checkout, single commit — no history available |

A lore/PatchWork search by the function names below is required before
submission.

---

## TB-XD-1: XDomain zero-length properties block → infinite loop in state work

**Score: 3/5** (logic certain; needs a hostile/buggy peer host to trigger;
no memory corruption, but a permanent wedge)

Location: `drivers/thunderbolt/xdomain.c:394-412` (`tb_xdp_properties_request`)

```c
if (!data) {
    data_len = res->data_length;              // xdomain.c:395, peer-supplied u16
    if (data_len > TB_XDP_PROPERTIES_MAX_LENGTH) { ... }
    data = kzalloc_objs(u32, data_len);       // xdomain.c:401
    ...
}
if (req.offset + len > data_len)
    len = data_len - req.offset;              // xdomain.c:408-409
memcpy(data + req.offset, res->data, len * 4);
req.offset += len;
} while (!data_len || req.offset < data_len); // xdomain.c:412
```

If the remote peer answers `PROPERTIES_RESPONSE` with `data_length == 0`:
`kzalloc_objs(u32, 0)` is `kzalloc(0)`, which by design returns
`ZERO_SIZE_PTR` (non-NULL, `include/linux/slab.h:264`), so the `if (!data)`
branch is never re-entered and `data_len` stays 0. The clamp at :408-409
sets `len = 0 - 0 = 0`, `req.offset` never advances, and the loop condition
`!data_len` stays true forever — the kernel re-sends PROPERTIES_REQUEST and
waits for the next reply, indefinitely. Each iteration is a full control
round-trip, so a peer that keeps replying wedges the worker in a tight loop;
a peer that stops replying just makes it sleep in `__tb_xdomain_request`.

Impact chain:

- Runs in `tb_xdomain_state_work` (`xdomain.c:1813-1814`) on the domain's
  *ordered* workqueue (`domain.c:398`, `alloc_ordered_workqueue`), so all
  other ordered domain work (hotplug, resets, other XDomains) stalls behind it.
- Removal cannot recover it: `tb_xdomain_remove` (`xdomain.c:2239`) calls
  `stop_handshake` → `cancel_delayed_work_sync` (`xdomain.c:756-760`), which
  waits for the currently-running state work — i.e. waits forever. Unplug /
  driver unload hangs in D state.

Trigger: host-to-host Thunderbolt cable; peer (patched Linux/macOS/Windows
host stack, or a buggy peer implementation) replies to PROPERTIES_REQUEST
with a well-formed response (matching route/UUID pass `tb_xdomain_match`,
`length_sn` passing the check at `xdomain.c:372-376`, `offset == 0`) but
`data_length = 0`. Note the local side always advertises a non-zero block,
so `0` is never legitimate.

Fix sketch: reject `data_len == 0` after :395 (`-EINVAL`), and/or bail out
if a reply makes no progress (`len == 0` while `req.offset < data_len`).

## TB-ICM-2: Falcon Ridge topology walk indexes past the 14-entry array

**Score: 3/5** (textbook missing bounds check; sender is ICM firmware, so
exploitability rests on buggy/compromised firmware or a topology the
firmware enumerates beyond its own packet cap)

Location: `drivers/thunderbolt/icm.c:409-469` (`icm_fr_get_route`)

- `icm.c:416` — `index = port >> ICM_PORT_INDEX_SHIFT` extracts a full u8
  from the firmware-supplied port word; only `0xff` is mapped to 0
  (`icm.c:409-418`), so index can be up to **254**.
- `icm.c:426-430` — the response array is allocated for exactly
  `ICM_GET_TOPOLOGY_PACKETS` (= 14, `tb_msgs.h:161`) entries.
- `icm.c:440-446` — `sw = &switches[index]` with no `index < npackets` check;
  `icm.c:455-458` repeats the unchecked index inside the depth loop, and
  `icm.c:464` then reads `sw->route_hi/lo` from the out-of-bounds entry.

Index 254 × ~152-byte entry ≈ 38 KiB past a ~2.1 KiB heap allocation:
heap OOB read of `first_data`, `switch_index`, `ports[]`, `route_hi/lo`
(KASAN-detectable). Reached on device-connected handling at
`icm.c:805` (resume re-route) and `icm.c:864` (new switch), i.e. plain
hotplug of a downstream device on FR hardware. The `link` argument itself
is safe (masked to 3 bits by callers).

Fix sketch: validate `index >= npackets` (both sites) and return `-ENODEV`,
mirroring that `index == 0` already fails at `icm.c:441-444`.

## TB-ICM-3: ICM `security_level` can exceed the enum and is used as an array index

**Score: 2/5** (real OOB read, but only a debug-print pointer deref, and the
sender is host ICM firmware)

Locations:

- `icm.c:493` (FR): `*security_level = reply.security_level & ICM_FR_SLEVEL_MASK`
  — mask `0xf` (`tb_msgs.h:153`), range 0–15.
- `icm.c:1059` (TR): mask `GENMASK(2,0)` (`tb_msgs.h:351`), range 0–7.
- `icm.c:1547` (AR): mask `GENMASK(3,0)` (`tb_msgs.h:302`), range 0–15.
- `enum tb_security_level` has only 6 values (0–5,
  `include/linux/thunderbolt.h:59-65`); `tb_security_names[6]` at
  `domain.c:110-117`.
- `domain.c:457-458` (`tb_domain_add`): `tb_security_names[tb->security_level]`
  with **no bounds check**, while `security_show` at `domain.c:267` already
  guards with `< ARRAY_SIZE(...)` — inconsistent.

A firmware reply with a reserved level ≥ 6 makes `tb_domain_add` load a
pointer up to 9 entries past the array and pass it to `%s`. Adjacent
`.rodata` pointers will usually just print garbage, but a bad adjacent
pointer faults in printk. Downstream policy checks all use equality
(`domain.c:243-244`, `switch.c:2249-2250,2266-2267`), so an out-of-range
value silently behaves like "no restrictions" rather than a defined level.

Fix sketch: validate in `icm_driver_ready` (`icm.c:2021-2024`) or at the
three assignment sites — reject/clamp values `>= TB_SECURITY_NOPCIE + 1`;
also bounds-check the print at `domain.c:458` for defense in depth.

## TB-NVM-4 (minor): `nvm_authenticate` sysfs accepts any positive integer and writes

**Score: 1/5** (root-only sysfs, fwupd is root anyway; correctness wart)

Location: `drivers/thunderbolt/switch.c:2105-2136` (`nvm_authenticate_sysfs`)

Valid values are 1/2/3 (`tb.h:69-71`). For any other `val > 0`
(e.g. `echo 42`), the `else` branch at `switch.c:2118-2128` runs
`nvm_validate_and_write()` if an image is cached and not yet flushed, then
returns success without authenticating. Negative values merely clear the
auth status and return 0. Fix: whitelist `0 <= val <= AUTHENTICATE_ONLY`,
else `-EINVAL`.

---

## Areas audited and cleared / rejected

- **`tb_xdomain_handle_request` short packet** (`xdomain.c:2636-2640`): reads
  `length_sn` before validating `size`. Mitigated in practice: ctl drops
  frames < 4 bytes before CRC (`ctl.c:458-462`), the buffer is a fixed
  256-byte DMA pool (`ctl.c:668-669`, `TB_FRAME_SIZE` at
  `include/linux/thunderbolt.h:654`), and the length check at
  `xdomain.c:2637` rejects before any use. Reads stale pool bytes only —
  hardening at most. (Related units wart: `tb_xdomain_match` at
  `xdomain.c:101` compares byte-sized `frame.size` against
  `response_size / 4`; copy at `xdomain.c:126` uses `min()` correctly, so
  no overflow.)
- **`icm_copy` short ICM response** (`icm.c:286-297`): copies
  `response_size` bytes without checking `frame.size`; source is the same
  256-byte DMA pool and all callers' structs fit, so worst case is stale
  pool data in the reply buffer, not heap OOB.
- **ICM event size not stored/checked** (`icm.c:1781-1800`,
  `icm_handle_notification` at `icm.c:1749-1770`): handlers cast the packet
  to fixed structs (up to ~240 bytes) from an exact-size `kmemdup`. A short
  firmware packet would OOB-read, but the sender is NHI firmware itself
  (trusted boundary) — noted, not scored.
- **ICM notification lifetime** (`icm.c:1797`, `n->tb` without
  `tb_domain_get`): mitigated by `tb_domain_remove` flushing `tb->wq`
  (`domain.c:510`) before unregister, and ctl being stopped first.
- **Tunnel activation NULL path** (`tunnel.c:2444-2460` dereferences
  `paths[i]` unchecked): unreachable — every `tb_tunnel_alloc_*` fails out
  before returning if any path allocation fails.
- **DMA tunnel validation** (`tunnel.c:1936-1946`): ring 0 / zero-path
  rejected; hop IDs are locally allocated, not firmware-supplied.
- **DP DPRX work lifetime** (`tunnel.c:1093-1154`): refcounted
  (`tb_tunnel_get`/`tb_domain_get` at :1131-1132, put on cancel at
  :1149-1152 or completion at :1121-1122), `dprx_canceled` checked under
  `tb->lock` — looks correct.
- **Switch hot-remove** (`switch.c:3450-3485`): recursion under `tb->lock`,
  NVM removed before `device_unregister`; sysfs stores take `tb->lock`
  (trylock + `restart_syscall`), so no obvious UAF found in scope.
- **Switch allocation bounds** (`switch.c:2521`): `max_port_number` is a
  6-bit field (`tb_regs.h:173`, max 63); depth gated by
  `tb_switch_exceeds_max_depth` (`switch.c:2515`).

## Bottom line

TB-XD-1 and TB-ICM-2 are the two worth pursuing (both are small,
self-contained validation fixes in one function each); TB-ICM-3 is a trivial
companion hardening fix. All are UNVERIFIED against lore/PatchWork/syzbot
due to the blocks above, and none has a QEMU-feasible reproducer — physical
Thunderbolt hardware (FR ICM host for ICM issues, two cabled hosts for the
XDomain issue) is required to demonstrate any of them.
