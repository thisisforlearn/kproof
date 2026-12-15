# Wave-8 triage (2026-12-15) — 20 hunts, lore duplicate gate

Browser lore searches by main agent 2026-12-15 for top candidates.
PatchWork/syzbot recheck still owed at send time.

## Dropped as duplicates / negatives

- SCTP: Cookie Preservative / Unrecognized-Chunk / SACK gap defects all
  already submitted upstream (Vosburgh, Stellman, Shao 2026) — dropped by hunter.
- fsverity: no candidate ≥3/5 survives (unreachable/documented trade-offs).
- HID resolution-multiplier overflow: submitted PatchWork 14815995 (2026-09-15).
- lib/crypto AES KUnit gaps + GCM/CCM semantics: Biggers Nov-2026 series pending.
- Input wave-6 style dupes also caught in-wave (see wave-6 reports).

## Clean on lore (implementation queue)

1. **ACPI `_EJD` string type confusion** (acpi-hunt top, 4.5/5) —
   scan.c:986 uses _EJD result as string unchecked; crafted SSDT faults
   at boot. Lore query acpi+_EJD+type+check: no relevant hits.
   Proof: QEMU -acpitable crafted SSDT.
2. **USB gadget configfs OTG descriptor file-global** (gadget-hunt C1,
   4/5) — unbind of one gadget frees/NULLs global OTG desc still aliased
   by another bound gadget; host GET_DESCRIPTOR(OTG) memcpy(NULL).
   Lore clean. Proof: dummy_hcd num=2,is_otg=1.
3. **FUSE writeback nsec clamping** (fuse-hunt C1, 4/5) — daemon-raw
   invalid nsec stored permanently (inode.c:415-416 + cache_mask skip).
   Lore clean (1 irrelevant hit). Proof needs raw FUSE daemon helper.
4. **HID `value-min` signed overflow** (hid-hunt #1, 3/5; proof 4/5) —
   INT_MIN logical min + INT_MAX array value via UHID_INPUT2 -> UBSAN.
   Proof: QEMU uhid + UBSAN/clang config. Patch: u32 cast.
5. **gpiolib reserved-ranges u32 wrap** (4/5) + `desc->hog` never set (4/5)
   — lore clean. Proof needs arm64 PL061+DTB (harness is x86 — deferred).
6. **OF core args[16] overflows** (irq.c:461, base.c:1586, both 4/5) —
   same family as pinctrl (patch done); proof needs arm64 DTB/unittest.
7. **seccomp notify_recv copy-fault state clobber** (3/5), **power-supply
   sysfs truncation via test_power** (3/5), **cpufreq/procfs 4/5s from
   wave 6** (proofs harder), **clk already proven**, LED/IPC in CI run
   49507874368.
8. Evergreen queue: btrfs drop_level (patch done, crafted-image harness
   pending), module SHT_NULL (patch done, crafted-ELF harness pending),
   timerfd/perf/DVB from wave 5.

Reports: findings8/{gpiolib,fsverity,sctp,gadget,libcrypto,dmabuf,fuse,irq,
clocksource,x86mm,ofcore,acpi,power,slub,bridge,hid,seccomp,tls,vhost,audit}-hunt.md
