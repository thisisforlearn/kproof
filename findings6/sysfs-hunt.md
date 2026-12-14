# sysfs/params core hunt — findings6/sysfs-hunt.md

Date: 2026-12-14. Kernel snapshot: single-commit import `36727e33dc6a` (no usable
in-scope history). Kernel not modified/built/run (per constraints); all items below
are code-confirmed by full reads of `fs/sysfs/{file,group,dir,symlink,mount}.c`,
`kernel/params.c`, `kernel/module/sysfs.c`, plus targeted context reads in
`fs/kernfs/` (read-only, to verify lifetime guarantees — no kernfs bug is claimed).

## HARD GATE — duplicate search (all finalists): UNVERIFIED

Per instructions, lore/PatchWork/syzbot were attempted for each finalist on
2026-12-14 and **all were unreachable/unfilterable**:

- `websearch` (designated search integration): HTTP 402 on all queries.
- lore.kernel.org: Anubis bot wall ("Making sure you're not a bot!").
- patchwork.kernel.org API: Anubis bot wall.
- syzkaller.appspot.com: dashboard loads, but `?q=`/`search` params are ignored
  (returns unfiltered dashboard, 41k lines) — no filtered result obtainable.
- Fallbacks: DuckDuckGo HTML = captcha; Brave = HTTP 429; Bing = irrelevant
  results; MARC (marc.info) loads but its search params are ignored (returns
  latest linux-kernel page); spinics = transport error.

**Consequence:** duplicate status is UNVERIFIED for every candidate below.
Do not submit any of them as "confirmed unsubmitted" until lore/PatchWork/syzbot
are re-checked from an unblocked network. Scores include a deduction for this.

---

## F1. `param_array_get()` writes past the PAGE_SIZE sysfs buffer — heap overflow on read

**Location:** `kernel/params.c:477-496` (`param_array_get`), re-read confirmed.

```c
283-ish loop:
for (i = off = 0; i < (arr->num ? *arr->num : arr->max); i++) {
    if (i) buffer[off - 1] = ',';                    // :486
    ret = arr->ops->get(buffer + off, &p);           // :489
    off += ret;                                      // :492  (unbounded)
}
buffer[off] = '\0';                                  // :494  (unbounded)
```

Mechanism: the element `.get` ops (`STANDARD_PARAM_DEF`, params.c:215-242;
`param_get_charp`, :292-295; `param_get_string`, :530-534) all call
`scnprintf(buffer, PAGE_SIZE, …)` — they assume they own a full PAGE_SIZE buffer
at offset 0. `param_array_get` passes `buffer + off` with no remaining-space
accounting, so once the accumulated array text approaches PAGE_SIZE, each element
get can write up to PAGE_SIZE bytes starting at `off` — far past the sysfs
buffer. The return value `off` is likewise unbounded (`buffer[off]='\0'` at :494
is itself an OOB write). Callers cannot save it: `param_attr_show`
(params.c:563-576) passes the kernfs seq_file buffer, and `sysfs_kf_seq_show`
(fs/sysfs/file.c:46-80) only checks the *return value* (`count >= PAGE_SIZE`
WARN/truncate at :73-77) **after** the overflow has already happened.

Reachability (primary instance): `snd-usb-audio` as a module
(`sound/usb/card.c:73-76,81-104`):
`char *quirk_alias[SNDRV_CARDS]` (default `CONFIG_SND_MAX_CARDS=32`,
sound/core/Kconfig:147-150), `module_param_array(quirk_alias, charp, NULL, 0444)`.
`num == NULL`, so the get loops over all `arr->max = 32` elements. A module
loader (`finit_module` opts string has no PAGE_SIZE/COMMAND_LINE_SIZE limit) can
set five elements of 1000 chars each (under the 1024 cap in
`param_set_charp`, params.c:262-289):
`insmod snd-usb-audio.ko quirk_alias=<1000>,<1000>,<1000>,<1000>,<1000>`.
Get output: 5×(1000+`\n`) = 5005, plus 27 NULL elements printed as `"(null)\n"`
(7 each) = 5194 total. The 5th element get writes at offset 4004 with an assumed
4096 budget → writes bytes 4004..5005 into the PAGE_SIZE seq buffer: ~900-byte
heap overflow, deterministic under KASAN (`param_get_charp`/`scnprintf`).
The file is mode 0444, so the *triggering read* needs no privilege:
`cat /sys/module/snd_usb_audio/parameters/quirk_alias` (any user) after the
privileged module load. Same pattern: `id`/`delayed_register` charp[32].

A systematic scan of all in-tree `module_param_array(..., charp, NULL, <readable>)`
instances confirms this is not driver-specific: ~100 such arrays, almost all
`charp[SNDRV_CARDS]` with `num == NULL` and perm 0444 — e.g. `sound/core/init.c`
(`slots`), `sound/hda/controllers/intel.c` (`id`/`model`/`patch`),
`sound/pci/ice1712/ice1712.c` (`model`), `sound/usb/caiaq/device.c`,
`sound/usb/usx2y/*`, `drivers/hid/hid-prodikeys.c`, `sound/drivers/{aloop,dummy,virmidi}.c`
— plus s390 `dasd`. Any of them loaded as a module with long opts values reaches
the same unbounded aggregation; `snd-usb-audio` is just the cleanest example.
(Scan performed read-only over the tree; regex over `module_param_array*` +
`char *name[...]` declarations, `num==NULL`, perm != 0.)

Secondary instance: s390 `dasd[256]` charp, `S_IRUGO`
(drivers/s390/block/dasd_devmap.c:80-81). The legacy built-in `__setup("dasd=")`
path (:107-125) stores pointers into the command line with **no** 1024-char cap;
with the default s390 `CONFIG_COMMAND_LINE_SIZE=4096` (arch/s390/Kconfig:522-525)
one ~4000-char token plus 255 NULL elements gives ≈5786 bytes of get output.

Note the setup step needs privilege (module load / boot cmdline) — that limits
severity, but the overflow itself is triggered by an unprivileged read of a
world-readable file, and set-then-read is the normal sysfs contract.

Fix sketch (kernel/params.c): bound the accumulation. Since the `.get` signature
has no size parameter, the minimal safe fix is a PAGE_SIZE bounce buffer per
element (kmalloc/GFP_KERNEL is fine — callers hold `kernel_param_lock`, a mutex),
`memcpy` only `min(ret, PAGE_SIZE-1-off)` bytes, stop/truncate at PAGE_SIZE-1,
and guard the `buffer[off-1]` comma write with `off > 0`. Truncation matches
existing sysfs behaviour for over-long shows (file.c:73-77).

Dup gate: UNVERIFIED (see header). **Score: 3.5/5** — real heap overflow in core
code with a concrete in-tree trigger and easy KASAN proof; deducted for the
privileged setup step and the unresolved duplicate check.

## F2. Unlocked `targ->sd` dereferences in `sysfs_rename_link_ns()` and `sysfs_link_change_owner()`

**Locations:** `fs/sysfs/symlink.c:179-180`, `fs/sysfs/file.c:644` — re-read confirmed.

```c
// symlink.c:179-180 (sysfs_rename_link_ns)
if (targ->sd)
    old_ns = targ->sd->ns;

// file.c:644 (sysfs_link_change_owner)
kn = kernfs_find_and_get_ns(kobj->sd, name, targ->sd->ns);
```

fs/sysfs/dir.c:83-97 documents the protocol: "@kobj->sd may be removed anytime"
by a non-owner, so accesses to a *target* kobject's `->sd` must be synchronised
with `sysfs_symlink_target_lock` (`sysfs_remove_dir()` NULLs `kobj->sd` under
that spinlock). The create path (`sysfs_do_create_link_sd`, symlink.c:34-39) and
the delete path (`sysfs_delete_link`, symlink.c:131-134) and
`compat_only_sysfs_link_entry_to_kobj` (group.c:480-484) all take the lock.
These two sites are the only remaining target dereferences that do not
(grep-verified over fs/sysfs/): a concurrent `sysfs_remove_dir(targ)` between the
`if (targ->sd)` check and the `->ns` load gives a NULL+offset deref in
rename_link_ns; reading a freed kernfs_node (freed via `call_rcu` in
kernfs_put, fs/kernfs/dir.c:620) gives a UAF read in both. Only the ns *pointer
value* is needed afterwards (pointer comparison in `kernfs_find_and_get_ns`),
so copying it under the lock — exactly the `sysfs_delete_link` pattern — is a
complete fix.

Trigger: concurrent device rename + unregister. Callers:
`device_rename()` (drivers/base/core.c:4630,4641), `br_sysfs_renameif()`
(net/bridge/br_sysfs_if.c:416), `sysfs_link_change_owner` via
device/subsys owner change (drivers/base/core.c:4866). Many callers serialise
(rename/unregister under RTNL etc.), so a deterministic userspace trigger is
unlikely today; KCSAN would flag the unlocked `targ->sd`access race against the
locked write in `sysfs_remove_dir` if both paths are exercised concurrently.

Dup gate: UNVERIFIED (see header). **Score: 2/5** — genuine protocol violation
with an in-tree precedent fix pattern, but race-window/proof feasibility is low
and caller serialisation may make it unreachable in practice.

## F3. `module_sect_read()` rejects all partial reads with `-EINVAL`

**Location:** `kernel/module/sysfs.c:28-53` — re-read confirmed.

```c
if (pos != 0)
    return -EINVAL;                       // :35-36
wrote = scnprintf(bounce, sizeof(bounce), "0x%px\n", …);
count = min(count, wrote);
memcpy(buf, bounce, count);
return count;
```

The bounce-buffer design (comment :38-45) explicitly anticipates a too-small
user buffer, but any read that returns short (`count < wrote`) leaves `pos > 0`,
and the next read fails with `-EINVAL` instead of returning the remainder or 0.
Deterministic trigger: as root, `dd if=/sys/module/<mod>/sections/.text bs=1`
fails on the second byte, while plain `cat` works. The same flaw hits full-size
reads whenever the formatted pointer is shorter than the declared
`MODULE_SECT_READ_SIZE` (e.g. `"(null)"` output under `kptr_restrict=2` without
CAP_SYSLOG: wrote=7 < size=19, so the *second* `cat` read at pos=7 gets
`-EINVAL` instead of EOF). Compare `sysfs_bin_attr_simple_read`
(fs/sysfs/file.c:814-820), which handles `pos` correctly, and the notes attrs in
the same file, which use it.

Fix: drop the `pos != 0` rejection; `if (pos >= wrote) return 0;`
`count = min(count, wrote - pos); memcpy(buf, bounce + pos, count);`

Dup gate: UNVERIFIED (see header). **Score: 2/5** — trivially provable
correctness bug with a compact fix, but impact is confined to reading
`/sys/module/*/sections/*` (0400, root) with small-buffer readers; low
maintainer priority expected.

---

## Investigated and rejected

- **Kernfs removal vs open file / immediate free of param & sect attrs**
  (`module_param_sysfs_remove`, kernel/params.c:737-747; `remove_sect_attrs`/
  `remove_notes_attrs`, kernel/module/sysfs.c:122-134,210-222 — "positive no one
  is using" comments): **not a bug.** `kernfs_remove` deactivates the node and
  drains active refs (fs/kernfs/dir.c:510-553); every kernfs file op rechecks
  `kernfs_get_active_of()` and returns `-ENODEV` before touching `kn->priv`
  (fs/kernfs/file.c:172,258,343), so post-removal reads/writes on an open fd
  never dereference the freed attr. Verified, rejected.
- **`param_array_set` bounds** (params.c:418-465): `*num==max` checked before
  each element write; `kp.arg` only advances post-success. Safe. Its partial
  update on error and comma→NUL mangling are pre-existing semantics, not
  memory-safety bugs (sysfs buf is a disposable NUL-terminated kernfs copy,
  fs/kernfs/file.c:320-336).
- **`param_set_charp` cap** (params.c:262-289): 1024 + `strnlen` check correct
  for all three call paths (cmdline token, module opts, NUL-terminated kernfs
  buf). The bug in F1 is in the *get* aggregation, not the set cap.
- **Bin read/write `pos+count` overflow** (fs/sysfs/file.c:82-103,149-168):
  kernfs caps each op to ≤PAGE_SIZE (fs/kernfs/file.c:241,321) and VFS
  `rw_verify_area` bounds `pos+count`; `sysfs_kf_bin_write` additionally clamps
  to `size-pos`. No overflow path found.
- **`sysfs_group_attrs_change_owner` `break` on INVISIBLE** (group.c:525,548):
  not a bug — `SYSFS_GROUP_INVISIBLE` is only ever returned for `n==0` by the
  `DEFINE_*_SYSFS_GROUP_VISIBLE` macros (include/linux/sysfs.h:168-231), i.e.
  only when the whole group is invisible and no files exist.
- **`sysfs_merge_group` NULL `.name`/`.attrs`** (group.c:365-392): the doc
  comment promises an error for NULL name but the code dereferences; however
  this is kernel-internal API misuse with no in-tree caller passing NULL, and
  `kernfs_find_ns` would WARN/crash only for such a caller. Not mergeable as a
  standalone security fix; possible one-line `!grp->name`/`!grp->attrs` guard
  if a maintainer ever touches it.
- **`add_notes_attrs` index arithmetic** (kernel/module/sysfs.c:151-208):
  `loaded` counts non-empty sections in the same order `add_sect_attrs` filled
  `sect_attrs->attrs[]`; allocation counts match. Correct.
- **Modinfo double-free on setup failure** (kernel/module/sysfs.c:269-321):
  `module_remove_modinfo_attrs` leaves `mod->modinfo_attrs` dangling, but the
  only caller path (`load_module`, kernel/module/main.c:3593-3595) goes to
  `coming_cleanup`, never re-entering teardown, and the module struct is freed
  with the pointer. Not exploitable. (Also `free_modinfo_*` NULLs its field.)
- **`param_attr_store` newline handling for numeric/bool params:** `kstrto*`
  and `kstrtobool` reject embedded garbage; `charp` retaining a trailing `\n`
  from `echo` is long-standing behaviour, not over/underflow.

## Summary

| # | Bug | Location | Score/5 |
|---|-----|----------|---------|
| F1 | `param_array_get` PAGE_SIZE heap overflow on sysfs read | kernel/params.c:477-496 | 3.5 |
| F2 | Unlocked `targ->sd` deref (NULL/UAF race) ×2 | fs/sysfs/symlink.c:179-180; fs/sysfs/file.c:644 | 2 |
| F3 | `module_sect_read` partial-read `-EINVAL` | kernel/module/sysfs.c:35-36 | 2 |

All three: duplicate gate UNVERIFIED (lore/PatchWork Anubis-blocked, websearch
HTTP 402, syzbot search unfilterable) — re-check before any submission.
No kernel files were modified; no build/run performed.
