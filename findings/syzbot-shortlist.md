# syzbot shortlist - upstream Linux (open bugs, repro available, no fix posted)

Source: https://syzkaller.appspot.com/ (upstream instance), fetched 2026-12-08.
At fetch time the upstream open-bugs table listed 1169 entries. I kept rows that have a
reproducer (syz and/or C), whose Discussions column shows no **PATCH** entry, and whose
title is not marked invalid/duplicate. That left 409 candidates; the 25 below are ranked by
(a) likelihood the bug is still present on mainline (recent "last seen" and recurring crashes),
(b) how small the fix probably is, and (c) clarity of the reproducer.
"Last seen" values are relative to the 2026-12-08 dashboard snapshot and drift over time.
I opened the individual bug pages for the top 5 and for `kernel BUG in filemap_unaccount_folio`
to verify status; the rest come from the dashboard table only.

| rank | title | subsystem | crash type | repro | cause bisect | fix bisect | last seen | priority | URL |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | kernel BUG in f2fs_evict_inode (4) | f2fs | kernel BUG (BUG_ON) | syz, C | done | - | 2h04m | high | https://syzkaller.appspot.com/bug?extid=5c81eb8c0a380fa578b5 |
| 2 | KASAN: slab-use-after-free Read in atkbd_event_work | usb (input) | KASAN slab-use-after-free | syz, C | done (AI) | - | 36d | high, actionable | https://syzkaller.appspot.com/bug?extid=f8a0f50ead274d8516d3 |
| 3 | possible deadlock in ocfs2_reserve_suballoc_bits | ocfs2 | possible deadlock (lockdep) | syz, C | done | - | 4h59m | high | https://syzkaller.appspot.com/bug?extid=5d516fba7bc3c966c9a9 |
| 4 | KASAN: slab-use-after-free Read in acpi_ut_update_object_reference | acpica | KASAN slab-use-after-free | syz | inconclusive (AI) | - | 14d | high, actionable | https://syzkaller.appspot.com/bug?extid=c6c92a97a9907f92fa1c |
| 5 | BUG: unable to handle kernel paging request in ioat_pci_probe | dmaengine | page fault in probe | syz, C | done (AI) | - | 1d23h | high | https://syzkaller.appspot.com/bug?extid=79a6b3f7a8df01f58774 |
| 6 | WARNING in btrfs_add_to_free_space_tree (2) | btrfs | WARNING | C | done | - | 49m | high | https://syzkaller.appspot.com/bug?extid=554a2e08e4abc56984a9 |
| 7 | INFO: task hung in crda_timeout_work (8) | wireless | task hung | syz, C | done | error | 5h50m | high | https://syzkaller.appspot.com/bug?extid=d41f74db64598e0b5016 |
| 8 | INFO: task hung in reg_process_self_managed_hints | wireless | task hung | syz, C | done | - | 4h12m | high | https://syzkaller.appspot.com/bug?extid=1f16507d9ec05f64210a |
| 9 | WARNING in btrfs_run_delayed_refs (2) | btrfs | WARNING | syz, C | done | error | 5h16m | high | https://syzkaller.appspot.com/bug?extid=810ea5febd3b79bdd384 |
| 10 | possible deadlock in ocfs2_setattr | ocfs2 | possible deadlock (lockdep) | syz, C | done | - | 1d19h | high | https://syzkaller.appspot.com/bug?extid=d78497256d53041ee229 |
| 11 | INFO: task hung in __start_renaming | ext4 | task hung | syz, C | done | error | 1d07h | high | https://syzkaller.appspot.com/bug?extid=2fefb910d2c20c0698d8 |
| 12 | INFO: task hung in exit_mm (5) | kernel | task hung | syz, C | done | - | 1d10h | high | https://syzkaller.appspot.com/bug?extid=1c6607097b258f18065c |
| 13 | INFO: task hung in process_measurement (3) | integrity, lsm | task hung | syz, C | done | done | 1d22h | high | https://syzkaller.appspot.com/bug?extid=cb9e66807bcb882cd0c5 |
| 14 | kernel panic: kernel: panic_on_warn set ... (3) | bluetooth | panic_on_warn | syz, C | done | - | 5d19h | high | https://syzkaller.appspot.com/bug?extid=fe5ea83cdd7fc263f452 |
| 15 | INFO: rcu detected stall in sys_setsockopt (4) | mm | RCU stall | syz, C | done | inconclusive | 4d22h | high | https://syzkaller.appspot.com/bug?extid=6e61d59e9d2150c8492b |
| 16 | WARNING in __add_block_group_free_space | btrfs | WARNING | C | done | - | 4d11h | high | https://syzkaller.appspot.com/bug?extid=6931616d57696102d8aa |
| 17 | kernel panic: hung_task: blocked tasks (2) | kernel | hung-task panic | syz, C | done | error | 21d | high | https://syzkaller.appspot.com/bug?extid=607aa822c60b2e75b269 |
| 18 | possible deadlock in page_cache_ra_order | ntfs3 | possible deadlock (lockdep) | syz, C | done | - | 45d | high | https://syzkaller.appspot.com/bug?extid=8bd419f88e25ab12cb75 |
| 19 | possible deadlock in hfsplus_block_allocate | hfs | possible deadlock (lockdep) | syz, C | done | error | 29d | high | https://syzkaller.appspot.com/bug?extid=b6ccd31787585244a855 |
| 20 | INFO: task hung in deactivate_super (3) | jfs | task hung | syz, C | done | error | 13d | high | https://syzkaller.appspot.com/bug?extid=cba6270878c89ed64a2d |
| 21 | KCSAN: data-race in mas_wr_store_entry / mtree_load | kernel (maple tree) | KCSAN harmful race | C | - | - | 12d | high, race:harmful | https://syzkaller.appspot.com/bug?extid=caa2ebc5f1f594970675 |
| 22 | WARNING: locking bug in finish_task_switch (3) | net | locking WARNING | syz, C | done | error | 71d | high | https://syzkaller.appspot.com/bug?extid=b5ddc2aecb8d1b29c871 |
| 23 | BUG: unable to handle kernel paging request in e1000_get_variants_82571 | intel-wired-lan | page fault | syz, C | done | error | 98d | high | https://syzkaller.appspot.com/bug?extid=0ddf1022b4d5c391c09b |
| 24 | UBSAN: shift-out-of-bounds in extAlloc (2) | jfs | UBSAN shift-out-of-bounds | syz, C | inconclusive | error | 21d | high | https://syzkaller.appspot.com/bug?extid=13e8cd4926977f8337b6 |
| 25 | kernel BUG in filemap_unaccount_folio | mm | kernel BUG | syz, C | done (invalidated) | error | 46d | high | https://syzkaller.appspot.com/bug?extid=17a207d226b8a5fb0fd9 |

## Top 5 in detail

**1. kernel BUG in f2fs_evict_inode (4)** - https://syzkaller.appspot.com/bug?extid=5c81eb8c0a380fa578b5
A `BUG_ON` at `fs/f2fs/inode.c:992` in `f2fs_evict_inode()`, reached from `generic_shutdown_super()` during umount of a crafted f2fs image; it has been crashing for 756 days, most recently ~2h before the snapshot, with thousands of crashes and both syz and C repros. The cause bisect points at a 2024 f2fs revert, which smells like a red herring. It is a good candidate because the crash is deterministic with the C repro, the fix is likely local to inode eviction error handling (turn the BUG into a proper error path, or fix the inconsistent inode state), and f2fs maintainers are responsive. Caveat: image-corruption bugs are sometimes triaged as "invalid image" - worth checking the f2fs list first.

**2. KASAN: slab-use-after-free Read in atkbd_event_work** - https://syzkaller.appspot.com/bug?extid=f8a0f50ead274d8516d3
A use-after-free in `atkbd_event_work()` (`drivers/input/keyboard/atkbd.c`): the input device allocated in `atkbd_connect()` is freed by `atkbd_disconnect()` -> `input_dev_release()` while the event work still runs (allocation/free stacks in the report confirm this). It carries `prio:high` + `actionable`, has syz and C repros, and the AI cause bisect points at old atkbd lifetime-handling code. This is a classic, small, self-contained lifetime fix (cancel/flush the work before teardown, or hold a device reference in the work). Note: a contributor test-booted a patch for it in Sep 2026 (test passed) but nothing was merged - check lore.kernel.org before duplicating effort.

**3. possible deadlock in ocfs2_reserve_suballoc_bits** - https://syzkaller.appspot.com/bug?extid=5d516fba7bc3c966c9a9
A lockdep circular-locking report in `fs/ocfs2/suballoc.c:904`: `ocfs2_reserve_suballoc_bits()` takes the extent-alloc system inode lock while holding `ip_xattr_sem`, whereas the `ocfs2_mknod()` path takes them in the opposite order via `ocfs2_reserve_local_alloc_bits()`. It reproduces with syz and C repros, still crashed ~5h before the snapshot, and the cause bisect (a vdpa_sim commit) is clearly unrelated. A good candidate if you like lock-order reasoning: the fix is confined to ocfs2 (reorder or drop the xattr semaphore around allocation), though it needs care. Related open report: `possible deadlock in ocfs2_setattr` (rank 10).

**4. KASAN: slab-use-after-free Read in acpi_ut_update_object_reference** - https://syzkaller.appspot.com/bug?extid=c6c92a97a9907f92fa1c
A use-after-free in the ACPICA interpreter: an `Acpi-Operand` object is freed through `acpi_ut_update_ref_count()` while another thread increments a reference in `acpi_ex_resolve_node_to_value()` (report at `drivers/acpi/acpica/utdelete.c:544`). The trigger is evaluating a `_PRT` package from `acpi_pci_irq_enable()` racing with PCI device removal (`acpi_pci_irq_disable()`). It is `prio:high` + `actionable`, still crashes (last 14d), and only has a syz repro (no C repro), so reproducer clarity is a bit lower. The fix could be small if the issue is missing locking around `_PRT` evaluation in `drivers/acpi/pci_irq.c`, but it may instead need an ACPICA refcount fix - moderate difficulty, real UAF.

**5. BUG: unable to handle kernel paging request in ioat_pci_probe** - https://syzkaller.appspot.com/bug?extid=79a6b3f7a8df01f58774
A page fault in `readb()` at `drivers/dma/ioat/init.c:1365` in `ioat_pci_probe()`: the faulting address is `0x1c008`, i.e. a bogus MMIO register base (`reg_base + 8`), so the driver reads a channel register before the BAR mapping/channel is valid. Triggered by manually binding the driver to a crafted PCI device; 4 crashes since Aug 2026, last ~2 days before the snapshot, with a C repro confirmed in Nov 2026. This is an excellent first driver bug: the fix is likely a few lines validating the `pci_resource`/`ioremap` result or the channel count before `readb`, entirely inside `drivers/dma/ioat/`.

## Caveats

- The dashboard column "done" for cause bisect only means a bisection completed; several results point at obviously unrelated commits (f2fs revert, vdpa_sim) and should be treated as noise.
- `fix bisect: done` (e.g. rank 13) hints that a fixing commit may already exist even though the bug is still open - verify before working on it.
- Pages change constantly; re-check each bug's status page before starting work. No entries here were invented: all rows come from the fetched dashboard table, and the top 5 plus rank 25 were verified on their bug pages.
