# kproof — TPM core hunt (2026-12-15)

Kernel tree (read-only): `linux/` VERSION=7, PATCHLEVEL=4, SUBLEVEL=0,
EXTRAVERSION=-rc6 (`linux/Makefile:2-5`), shallow checkout (single HEAD
`36727e33d`, no history available locally).
Scope honoured: `drivers/char/tpm/` core only — `tpm-dev.c`,
`tpm-dev-common.c`, `tpmrm-dev.c`, `tpm-interface.c`, `tpm-chip.c`,
`tpm2-space.c`, `eventlog/*` (+ the shared parser in
`include/linux/tpm_eventlog.h` they call). No chip transports, no
`vtpm_proxy`. No kernel files modified, nothing built or run.

## HARD GATE — duplicate search (lore / PatchWork / syzbot)

Recorded attempts on 2026-12-15, all blocked:

- `websearch` (4 queries: `tpm_find_and_validate_cc`, `tpm2_bios_measurements_start`,
  `final_events_preboot_size`, `syzbot tpm eventlog OOB`) → HTTP 402.
- lore.kernel.org (`/all/?q=tpm_find_and_validate_cc`,
  `/linux-tpm/?q=bios_measurements_start`) → Anubis bot-wall ("Making sure
  you're not a bot!"), no content returned.
- patchwork.kernel.org API (`?q=tpm2_find_and_validate_cc`,
  `?q=final_events_preboot_size`) → same Anubis bot-wall.
- syzkaller.appspot.com text search → HTTP 400.

Gate result: **UNVERIFIED** for every finding below. No duplicate was
found, but none can be excluded either. Re-run the above searches from an
unblocked network before submitting anything; drop any finding that turns
up already reported/in-flight (in particular F1 and F2, the classes most
likely to have prior discussion).

## Findings (ranked)

### F1. TPM2 eventlog seq_file: seek target is never validated; `show()` copies unchecked size — Score 3/5

Files: `drivers/char/tpm/eventlog/tpm2.c`, `include/linux/tpm_eventlog.h`
(parser shared with EFI early parsing).

Root cause, re-read and confirmed:

1. `tpm2_bios_measurements_start()` (`eventlog/tpm2.c:42-83`):
   - `*pos == 0`: first event is size-checked (`addr + size < limit`,
     lines 56-62) before `SEQ_START_TOKEN` is returned.
   - `*pos > 0`: the *second* event is checked (lines 65-71), then the
     loop at lines 73-80 validates each event it **steps over**
     (`addr + size >= limit → NULL`) and advances. When the loop ends it
     returns `addr` (line 82) — the **target** event for `pos >= 2` —
     without ever validating the target itself.
2. `tpm2_binary_bios_measurements_show()` (`eventlog/tpm2.c:144-148`)
   then does `size = calc_tpm2_event_size(event, ...)` and
   `seq_write(m, temp_ptr, size)` with **no limit check at all**.
   Normal sequential reading is safe only because
   `tpm2_bios_measurements_next()` (lines 111-119) validates the target
   before returning it. A seek breaks that invariant:
   `seq_lseek()` → `traverse()` calls `start()` with the seek record
   index (`fs/seq_file.c:309-342`), so `lseek(fd, 2, SEEK_SET)` on
   `/sys/kernel/security/tpm0/binary_bios_measurements` lands directly
   on the unvalidated path. (Contrast TPM1, which validates the target
   inside its start loop: `eventlog/tpm1.c:86-103`.)
3. The size calculation itself is unbounded. `__calc_tpm2_event_size()`
   (`include/linux/tpm_eventlog.h:165-297`) takes no length/limit
   parameter: it dereferences the 12-byte event header (lines 185-207),
   walks `count` digests reading `event->digests[i].alg_id`
   (line 234, via `mapping = marker` at line 247 when
   `do_mapping == false`), scans `efispecid->digest_sizes[j]` for
   `j < efispecid->num_algs` (lines 253-259; `num_algs` is a
   firmware-controlled `u32` from the first event, and `i`/`j` are
   `int`, so a `count`/`num_algs` > `INT_MAX` also overflows the loop
   counters), and finally reads `event_field->event_size` at the walked
   `marker` (lines 284-288). Callers compare the *result* against the
   log limit only after this traversal has already read out of bounds.
   The comment at lines 219-225 shows the authors already rely on this
   function to reject "arbitrary byte sequences immediately following a
   valid event log" — but the reads happen before the rejection.

Impact: with a crafted/truncated TPM2 log (event ≥3 whose header +
digest alg IDs match the first event's SpecID table, but whose
`event_size` field claims far more than the remaining log bytes),
`show()` copies `calc_size` bytes from a heap allocation of exactly
`log_size` (`devm_kmemdup`, `eventlog/efi.c:59`) into the seq buffer:
heap out-of-bounds read disclosed to the reader and/or a fault.
Readers must be root (`0440`, `eventlog/common.c:136-140`), which
bounds severity, but crafted-firmware-log parser hardening is an
accepted patch class here (cf. the existing FW_BUG handling in
`drivers/firmware/efi/tpm.c:100-103`), and KASAN reports a
slab-out-of-bounds read in `__calc_tpm2_event_size` even when the
copy itself is suppressed.

Proof feasibility (QEMU): build `CONFIG_TCG_TPM=m`, OVMF +
`-device tpm-tis` with a swtpm backend (`-chardev socket,id=ch0,path=…`
+ `-tpmdev emulator,…`). The ACPI TPM2 log area is ordinary guest RAM
pointed to by the firmware ACPI table, readable from the host side
beforehand; simplest deterministic trigger: boot to a guest shell
*without* loading tpm_tis, patch the log-area RAM via `/dev/mem`
(guest root) with ≥3 well-formed events and a truncated 3rd, then
`insmod tpm_tis.ko` (probe copies the log via
`eventlog/acpi.c:144-158`), then `python3 -c os.lseek(fd,2,0); os.read(fd,…)`
on the securityfs file. Under KASAN the OOB read fires inside
`__calc_tpm2_event_size` before the copy. No QEMU/swtpm exists on this
Windows host (checked `Get-Command`), so this was not executed here.

Fix sketch (for the eventual patch, not applied): validate the target
event at the end of `start()` the same way `next()` does
(`calc` + `addr + size < limit`, else `NULL`); defensively re-check
against `limit` in `show()`; and bound `__calc_tpm2_event_size()` —
either pass a remaining-length and bail before each dereference, or
cap `num_algs`/`count` against the bytes actually present in the
SpecID/first-event area and use unsigned loop counters.

### F2. EFI final-events log: `final_events_preboot_size` subtraction underflows — Score 2/5

File: `drivers/char/tpm/eventlog/efi.c`.

- `final_events_log_size` is a plain `int` (line 21) set from
  `efi_tpm_final_log_size` and only checked `== 0` (lines 70-73).
- Line 89: `final_events_log_size -= log_tbl->final_events_preboot_size;`
  — the subtrahend is a `u32` straight from the EFI configuration table
  (`include/linux/efi.h:1221-1226`), never compared against
  `final_events_log_size`.
- If `preboot_size > final_events_log_size`, the int goes negative.
  Line 95-97: `devm_krealloc(..., log_size + final_events_log_size, ...)`
  — `u32 + negative int` wraps modulo 2^32 and can *shrink* the
  allocation. Lines 111-113: `memcpy(log + log_size,
  final_tbl->events + preboot_size, final_events_log_size)` — the
  length converts to a huge `size_t`, source already past the
  `sizeof(*final_tbl) + final_events_log_size` mapping from line 75.
  Immediate fault / heap smash during chip registration.

Honest caveat (why only 2/5): in the standard stub boot flow the two
values are normally consistent — the stub computes
`final_events_preboot_size` as a prefix parse of the same table
(`drivers/firmware/efi/libstub/tpm.c:111-137`) and the kernel early
parser recomputes the total over the same events
(`drivers/firmware/efi/tpm.c:19-34,89-108`, returning 0-size on any
malformed event, which the line-71 guard catches). Exploiting the gap
needs a non-stub loader/firmware installing the
`LINUX_EFI_TPM_EVENT_LOG_GUID` table, table memory changed between
stub and kernel init, or equivalent inconsistency. It is a one-line
missing validation (`preboot > final_size →` fall back to the main
log, mirroring the existing `goto out` at lines 70-73) of exactly the
kind reviewers ask for on firmware-supplied tables, but a maintainer
may reasonably reply "cannot happen on a conforming boot path".

Proof feasibility: QEMU/OVMF as in F1 (tpm_tis built as module);
before loading it, locate the `linux_efi_tpm_eventlog` table in guest
physical memory (EFI config table list is also exposed via
`/sys/firmware/efi/config-table` traversal tooling) and overwrite
`final_events_preboot_size` with `final_size + 0x1000`; insmod then
faults in the `memcpy` at line 111 under KASAN. Feasible, but the
precondition is artificial — hence the score.

### F3. `/dev/tpmrm` write: length validation is dead code, and the validator double-multiplies handle count — Score 2/5

Files: `drivers/char/tpm/tpm-dev-common.c`, `drivers/char/tpm/tpm2-space.c`.

1. Both write paths pass the full 4096-byte buffer size, not the
   bytes the user actually wrote:
   - sync: `tpm_dev_transmit(..., priv->data_buffer, sizeof(priv->data_buffer))`
     (`tpm-dev-common.c:241-242`)
   - async: same at `tpm-dev-common.c:74-75`.
   Therefore `tpm_find_and_validate_cc()` in `tpm2-space.c:260-276`
   always validates against `len = 4096`; its
   `len < TPM_HEADER_SIZE + …` check (line 275) can never fire from
   userspace. A truncated command (declared length does not cover its
   handles, e.g. a 10-byte header-only `TPM2_FlushContext`) sails
   through space preparation — context/session load traffic and all —
   and only the TPM's own `RC_SIZE` stops it. No allocation OOB
   results, because `tpm_try_transmit()` sends only the header-declared
   `count` bytes (`tpm-interface.c:116-124,138,203`) and handle reads
   stay inside the 4096-byte `data_buffer`; be precise about that in
   any submission. The write-side check at `tpm-dev-common.c:209-213`
   (reject `size < header.length`) is the only length gate that works.
2. The validator itself is wrong: `tpm2-space.c:273-275` sets
   `nr_handles = 4 * (count)` (bytes) and then tests
   `len < TPM_HEADER_SIZE + 4 * nr_handles` — 16 bytes per handle.
   Compare the correct counting in `tpm2_map_command()` at
   `tpm2-space.c:237`. Today this is masked by bug (1); fixing (1)
   alone would break legitimate short commands (e.g. 14-byte
   `FlushContext`/`ContextSave`, whose single handle is forced at
   `tpm2-cmd.c:666-669`, would suddenly demand 26 bytes). The two must
   be fixed together: pass the user `size` (already validated
   `>= header.length`) to `tpm_dev_transmit()`, and drop the second
   `4 *`.

Proof feasibility: easiest of the set. QEMU + swtpm + `tpm-tis`,
open `/dev/tpmrm0`, write the 10-byte header-only FlushContext:
expected `-EINVAL` from the kernel before any TPM traffic, actual
behaviour is a full space load plus a TPM `RC_SIZE` response read
back successfully from the fd. Also confirms the 14-byte form works
today *only* because of the bypass. Observable without KASAN.

### F4 (minor, related). `tpm2_map_response_header()` ignores its length argument — Score 1/5

`tpm2-space.c:359-402` receives `len` (passed at line 528) but never
uses it: for a success response to a command with `RHANDLE` it reads
the handle at `rsp[TPM_HEADER_SIZE]` (line 382) with no
`len >= TPM_HEADER_SIZE + 4` check. A broken/malicious TPM returning
a 10-byte success header for such a command makes the kernel map a
stale handle out of the reused 4096-byte buffer — still inside the
allocation, so no OOB, but stale-data-driven session/object mapping
and pointless `ContextSave` attempts follow. One-line guard
(`-EFAULT` if too short when `RHANDLE` is set). Fold into an F3 patch
rather than submitting alone. Proof needs a misbehaving TPM backend
(custom swtpm script) — a conforming swtpm will not trigger it.

## Investigated and cleared (do not submit)

- **Chip lifetime vs open fds — no credible UAF found.**
  `tpm_open`/`tpmrm_open` take no explicit device reference, but they
  don't need one: `cdev_device_add()` sets the cdev's parent to the
  chip device (`fs/char_dev.c:547-549`), `chrdev_open` takes a cdev
  reference (`fs/char_dev.c:372-423`), and the kobject parent chain
  keeps `struct tpm_chip` alive until the last close — the documented
  contract (`fs/char_dev.c:573-582`: fops stay callable after
  `cdev_device_del`, device stays alive). For `tpmrm`, an extra
  reference is held explicitly (`tpm2-space.c:601`, dropped in
  `tpm_devs_release`, lines 566-572). Unregister nulls `chip->ops`
  under `down_write(&ops_sem)` (`tpm-chip.c:404-421`), which blocks
  `tpm_try_get_ops()` (`tpm-chip.c:133-163`); release flushes async
  work and the timer before freeing `priv`
  (`tpm-dev-common.c:280-287`). Eventlog seq opens take
  `get_device(&chip->dev)` (`eventlog/common.c:42,63`) and the log
  buffers are devm-owned by that device. No window found where
  `priv->chip` dangles.
- **No `/dev/tpmrm` ioctl exists in core.** `tpmrm_fops`
  (`tpmrm-dev.c:47-54`) is read/write/poll/release only; the sole
  TPM ioctl in the tree is in `tpm_vtpm_proxy.c`, out of scope.
- **`tpm_common_read()` offset handling — no concrete overflow.**
  `pread`/`lseek` are rejected because `nonseekable_open()`
  (`tpm-dev.c:39`, `tpmrm-dev.c:32`) clears
  `FMODE_LSEEK|FMODE_PREAD|FMODE_PWRITE` (`fs/open.c:1646-1650`), so
  `*off` only advances by bytes actually copied and resets when the
  response drains (`tpm-dev-common.c:152-169`). Negative (async
  error) `response_length` is handled at lines 147-150.
- **TPM1 eventlog parser** validates each target event before
  returning it (`eventlog/tpm1.c:86-97,124-134`) and its
  `get_event_name()` bounds (`eventlog/tpm1.c:172-216`) check out
  against `event_size`. The TPM1 ACPI branch lacks the table-length
  check the TPM2 branch has (`eventlog/acpi.c:98-102` vs 122-132),
  but ACPI table mappings are page-granular, so worst case is reading
  zero padding — impact too speculative to file.
- **No module parameter can supply a crafted log** (only
  `suspend_pcr`, `tpm-interface.c:39`, and unrelated bools). Crafted
  logs require firmware/hypervisor control or, as in F1/F2, a guest
  root patching guest RAM before the driver module loads — state
  that precondition plainly in any submission.

## Score summary

| # | Finding | Score/5 | Why |
|---|---------|---------|-----|
| F1 | TPM2 eventlog seek-target + unbounded `__calc_tpm2_event_size` | 3 | Real OOB read/copy in a parser maintainers already harden; needs crafted log + root reader |
| F2 | EFI `final_events_preboot_size` underflow → bogus `memcpy` | 2 | Missing validation, but boot-path invariant makes trigger artificial |
| F3 | `tpmrm` write passes 4096 not `size`; validator 4× double-count | 2 | Dead validation + latent breakage; TPM itself truncates, so no memory unsafety |
| F4 | `tpm2_map_response_header` ignores `len` | 1 | Stale in-buffer handle only; needs misbehaving TPM |

All scores include proof feasibility as discussed per finding.
Duplicate gate for all: **UNVERIFIED** (see top section) — re-check
lore/PatchWork/syzbot from an unblocked network before submitting.
