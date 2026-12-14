# Wave-5 triage (2026-12-14) — 18 hunts, browser duplicate gate on lore

Agent-side web was bot-walled (402/Anubis) for most hunters; all finalists
below were re-checked by the main agent via real-browser lore search
(`lore.kernel.org/all/?q=...`) before implementation. "Clean" = lore search
returned no relevant patch; PatchWork/syzbot recheck still owed at send time
for implemented winners.

## Dropped as duplicates (hard gate worked)

| Candidate | Duplicate found on lore |
|---|---|
| serial F1 TIOCSSERIAL baud_base wrap → div0 | Hugo Villeneuve v8 "[PATCH v8 2/2] serial: core: reject baud_base values that overflow port->uartclk in uart_set_info()" (2026-10-15) + div0 series |
| sched C1 `scan_size_mb=0` div0 | Xiang Gao "fix division by zero in task_nr_scan_windows() and task_scan_min()" (2026-04-16); Zhan Xusheng / lirongqing knob-validation series (2026-07..09) |
| NVMe F1 fabrics nr_write/nr_poll_queues wrap | "[PATCH] nvme-fabrics: limit nr_write_queues and nr_poll_queues when parsing" (Keith Busch reply 2026-12-08) |
| crypto C1 af_alg `ctx->more` stale | Guicai Ma "[PATCH 0/2] crypto: af_alg - fix ctx->more state and sleep deadlocks" (2026-12-07) |
| USB strongest (usb3_lpm_permit_store) | Already submitted 2026-09-19 (caught by hunter) |
| lib packing.c underflow | Already posted 2026-12-14 (caught by hunter) |

## Clean on lore (implementation queue, proof-friendly first)

1. **lib `__bitmap_shift_right` shift=128/nbits=64 wild memset** (lib2 F1,
   3/5) — KUnit-testable, deterministic. Lore: no relevant hits.
2. **lib rslib `init_rs_gfp(8,…,prim=5,…)` hang** (lib2 F2, 3/5) —
   KUnit/hang-testable. Lore: only 2018-2022 history.
3. **EHCI `companion_store` INT_MIN UB** (usb-hunt, 3/5) — QEMU+UBSAN
   deterministic via sysfs. Lore: 2 irrelevant hits.
4. **Btrfs `drop_level > root level` past tree-checker** (btrfs-hunt F1,
   4/5) — crafted-image mount NULL-deref. Adjacent CVE-2026-43046 fix
   (May 2026) covers `drop_level==0`, not `> root level`; distinct bound.
5. **module SHT_NULL `sh_name` unchecked → `strcmp` OOB** (module-hunt F1,
   4/5) — crafted ELF via finit_module (CAP_SYS_MODULE; guest root OK,
   requires CONFIG_MODULE_SIG off/none in harness). Module F2
   (`sh_addralign >= 2^32` truncation) is adjacent to a Nov-2026
   "[BUG] module: non-power-of-two sh_addralign" report — treat as
   risky/overlapping until that thread is read.
6. **perf STACK_USER u16 `header.size` truncation** (perf-hunt F1, 3/5) —
   deterministic software-event trigger. Lore: no relevant hits.
7. **DVB demux/dvr missing `dvb_device_put` leak** (media-hunt F1, 4/5) —
   vidtv + kmemleak. Lore: no relevant hits.
8. **timerfd CLOCK_REALTIME backward-jump tick underflow** (fdcore F2,
   3.5/5) — guest clock-set trigger. Lore: no relevant hits.

## Deprioritized (proof-hard or weak)

- Intel NICs: i40e NVMUpdate OOB (4/5) + FW count loops — no QEMU emulation.
- SCSI sd MODE SENSE OOB (4/5) — needs crafted device; sense-desc truncation (3/5).
- NFS LOCALIO race (4/5) / blocklayout volumes (3/5) — race/crafted-server proof.
- XFS symlink/DA-depth crafted image (3/5 each) — possible later batch.
- sched_rt_handler domain rebuild DoS (3/5), serial custom_divisor (2/5),
  IOMMU set (≤3/5), IPv4 set (2/5), mm shmem swapin (3/5), crypto rest (2/5).

## Reports

`findings5/{usb,nfs,ipv4,sched,mm,xfs,btrfs,nvme,scsi2,crypto,iommu,media,
intel-nic,lib2,fdcore,serial,perf,module}-hunt.md`
