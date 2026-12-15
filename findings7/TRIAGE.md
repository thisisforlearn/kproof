# Wave-7 triage (2026-12-15) — 20 hunts, lore duplicate gate

Browser lore searches by main agent 2026-12-15 (queries in session record).
PatchWork/syzbot recheck still owed at send time for implemented winners.

## Dropped as duplicates (hard gate)

| Candidate | Duplicate found |
|---|---|
| EROFS LZ4 in-place underflow (4/5) | Liu Chao "[PATCH] erofs: fix unsigned underflow in LZ4 in-place decompression" 2026-10-16 (+ CVE-2026-45999 stable backports) |
| sysfs `param_array_get` PAGE_SIZE overflow (3.5/5) | David Laight Jun-2026 "[PATCH] params: bound array element output to the caller's page buffer" series + Ren Wei "stage element output before concatenation" |
| DRM fence leaks / syncobj (caught by hunter) | Orth 2026-10-10, Chen 2026-09-01 submitted series |
| libata ATA32 passthrough sense (caught by hunter) | "[PATCH RESEND v4 3/4]" 2026-11-13 |
| input joydev shift / evdev packet_head / EVIOCSFF (caught by hunter) | Zhu Nov-2026, Abdelkader Feb-2026, Rodriguez Aug-2026 |
| PCI host-bridge double-put, pciehp pci_get_dsn(NULL) (wave-6, caught by hunter) | Nirmoy Das 2026-10-19, Priyank Rathod 2026-10-12 |

## Clean on lore (implementation queue, proof-friendly first)

1. **LED `led_classdev_get` NULL-parent deref** (led-hunt #1, 4/5) —
   `dev->parent->driver->owner` in led-class.c:232/285 for NULL-parent
   LEDs. Lore: no results. KUnit proof: register NULL-parent LED, led_get.
2. **IPC `sem_undo` semid-only keying across IPC namespaces** (ipc-hunt
   F1, 4/5) — undo for 1-sem set reused on 250-sem set after
   unshare(CLONE_NEWIPC); OOB R/W + wrong-ns application at exit.
   Lore: no relevant hits. QEMU C-helper proof via syscalls.
3. **clk rate-range rollback** (wave-6, 4/5) — already implemented,
   in CI run 49491561162. GitHub merged-search clean; lore recheck owed.
4. **cpufreq ondemand sampling_rate*rate_mult wrap div-zero** (4/5) —
   lore clean (only 2004 irrelevant). Proof depends on QEMU cpufreq binding.
5. **procfs oom_score_adj/clear_refs/coredump_filter missing ptrace
   recheck** (4/5) — lore clean. Proof: setuid helper + pre-exec fd.
6. **regulator_set_voltage_unlocked restore + power-budget leak** (4/5s)
   — lore clean. Hardware-less proof doubtful.
7. **trace user_events offset wrap / $arg truncation** (3.5/5s) — clean.
8. **hwmon_notify_event NULL template** (3/5, proof 5/5 claimed) — clean.
9. **power-supply sysfs truncation via test_power** (3/5) — proof easy.
10. **EROFS-adjacent / other 3/5s**: watchdog softdog races, MTD gluebi,
    bluetooth mgmt pending, netfilter validate_state latch, KVM
    SET_VCPU_EVENTS late -EINVAL, wireless hwsim IE truncation,
    RLIMIT_CPU wrap (trivial oracle, self-inflicted impact).

## Deprioritized

Thunderbolt/VFIO/RDMA (no QEMU hardware), MMC/libata crafted-device,
SPI/I2C (stub-blocked), netcore/fsnotify/input (2/5), Squashfs (3/5 weak
chain), zswap lock counter (fiddly proof), TPM eventlog (crafted ACPI log).

Reports: findings7/{drm,libata,mmc,hwmon,led,vfs,netcore,wireless,
thunderbolt,kvm,rdma,vfio,time,ipc,signal,zswap,erofs,squashfs,tpm,char}-hunt.md
plus wave-6: findings6/*-hunt.md, findings6/fix-clk.md, findings6/fix-pinctrl-patch.md
