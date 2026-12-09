# fix5-producer — guest producer v5: kill the early-exit class, tmpfs overlay fallback, footer accumulation (kproof, 2026-12-10)

Scope: `ci/scripts/repro-f2fs.sh` v4→v5 (the only repo file edited) +
this file. `check-log.sh`, kernel, workflows, initramfs builder and
all other files untouched (`git status` shows only these two).
Nothing built, committed, pushed or booted. Validation is syntax +
grep + a synthetic shell test (§6).

Inputs read first: `findings/fix4-serial-forensics.md`,
`findings/fix4-producer.md`, `findings/audit3-guest.md`,
`findings/fix4-image.md` (root `i_current_depth=0xFFFFFFFF`,
`i_dir_level=29`, root dentry block 5633 beyond the truncated
20 MB / 40427-sector image), and the run-5 baseline serial
(`artifacts/r5-baseline/serial.log`, 439 lines; F2FS-REPRO and
F2FS-fs lines extracted and used below).

## 1. Run-5 serial evidence → cause → fix mapping

CI run 48378148174 baseline leg, iteration 0 (`serial.log` lines
412–437, verified by direct read):

| serial line(s) | evidence | cause | v5 fix |
|---|---|---|---|
| 414–419 | `loop0: detected capacity change … 40427`; `build fault injection rate: 174`; `type: 0x3bfe8c`; `invalid crc value`; `Mounted with checkpoint version = 48b305e4` | f2fs mount + fault arming **worked** in v4 (busybox `mount -o loop,…` passthrough proven for the fault opts) | opts extended (§3) but arming pair unchanged; exact mount cmd now logged |
| 421–422 | `f2fs mount OK via loop-opt: /mnt0`; `Corrupted max_depth of 3: 4294967295` | mount returned 0; first root lookup hit the corrupted depth (`fs/f2fs/dir.c` clamp) | — |
| 423–428 | `mkdir /mnt0/lower|upper|work|mnt|my_configfs|sys rc=1 FAILED` ×6, **no errno text** | E2BIG from the corrupted root (see next rows); v4 suppressed stderr with `2>/dev/null`, so run 5's most important evidence was invisible except once | mkdir stderr unsuppressed (§2); per-dir `_lower_ok/_upper_ok/_work_ok/_mnt_ok` tracked; tmpfs fallback ladder (§4) |
| 429–431 | `stat …/sys/file0 rc=1 (expected)`; `stat /mnt0 (root) rc=0`; `touch -a /mnt0/. rc=0` | root inode itself reachable (already iget'ed at mount); children are not (root dentry block 5633 > EOF, fix4-image §3/§4) | unchanged single attempts, now unsuppressed; root stat becomes a footer-churn target (§5) |
| 433 | `mkdir: can't create directory '/mnt0/cgroup.cpu/': Argument list too long` (the one unsuppressed error, from `run_logged mkdir -p`) | same E2BIG create failure on the corrupted root | kept unsuppressed; this line is now also what the cgroup-create rc line pairs with (§2) |
| 434–435 | `mkdir -p cgroup path rc=1 …`; `mkdir -p … rc=1 (best-effort)` | best-effort path correctly continued | unchanged |
| **436** | `/repro-f2fs.sh: line 340: can't create /mnt0/cgroup.cpu/test/memory.limit_in_bytes: Argument list too long` | **the death**: v4 line 340 was `if : > "$path" 2>/dev/null` in the main shell. `:` is a POSIX special builtin; a redirection failure on a special builtin in a non-interactive shell is fatal — ash exited instead of taking the else branch | subshell form `( : > "$path" ) 2>/dev/null` (`repro-f2fs.sh:589`); justification in §2 |
| 437–439 | `init wrapper: reproducer returned, powering off`; ACPI S5; power down | PID-1 shell was gone; /init saw the script "return" and powered off. No overlay ladder, no churn, no teardown, no `done`, no iteration-finished line ever printed | script now survives every create failure of this class (§2, §6 synthetic proof); done/rc=0 semantics preserved (§7) |

Total guest lifetime after mount: ~0.1 s of kernel time
(4.032516 mount → 4.122706 power down). The v4 producer spine
(overlay ladder → churn → pressure → prune) never executed in
either leg of run 5.

## 2. Task 1 — kill the early-exit class (whole-script audit)

### 2.1 Site-by-site audit of special builtins and fatal patterns

POSIX special builtins: `. break : continue eval exec exit export
readonly return set shift times trap`. Audit method: grep for each
token with/without redirection over the whole v4 script, then
re-audit the v5 result.

| pattern | v4 sites | v5 verdict |
|---|---|---|
| `:` + redirection in main shell | **1 fatal site**: cgroup create (v4 line 340) | **0**. The only two colon-redirect code sites left are both subshell-wrapped: `/tmp` probe (`repro-f2fs.sh:186`, kept from v4) and cgroup create (`:589`). `grep -n ': >'` over the script returns exactly those two code lines (comments scrubbed of the literal sequence so the grep is machine-clean) |
| `:` bare (no redirection) | none in code | none; a bare `:` cannot fail |
| `printf >>` / `printf >` (regular builtin) | churn creates | kept, unsuppressed. Regular-builtin redirection failure returns 1 to the `if` without exiting (synthetic-proven, §6). Comment at the churn site states this |
| `echo > /proc/…` (regular builtin) | `panic_on_oops`, 2× `drop_caches` | converted to subshell form anyway (`( echo … > … ) 2>/dev/null`) — belt-and-braces so no sysctl write can ever be the fatal one on any ash build |
| `shift` (special builtin) in `run_logged` | 1 site, unguarded | **guarded**: `run_logged` now returns 2 with a log line when `$# < 2`, before any shift (`:209` area). Both real call sites pass label+command |
| `break` (special builtin) | top-level iteration loop | still only lexically inside loops (iteration loop; new footer-churn loop), never with a redirection — cannot fail. The new footer `break` is inside `while` by construction |
| `export PATH=/bin` (special builtin) | 1 site, top level | constant assignment, no redirection, runs before `set -u` consumers; cannot fail a conforming ash. Kept |
| `.` / `eval` / `exec` / `trap` / `readonly` / `exit` | none | none added. **No helper uses `exit`** (grep `\bexit\b` hits only comments); helpers return statuses only |
| unbound vars under `set -u` | latent: fallback/leak/footer vars did not exist in v4; several were read on paths where the strong path never set them | every helper now initializes all locals at entry before any branch reads them — `run_iteration` initializes 30+ vars (`:347–384`) including `_ovl_base/_ovl_on_f2fs/_ovl_tmpfs/_ovlbase_left/_leaked/_left/_ovl_left` and all footer counters; `mount_f2fs`/`mount_overlay_ladder`/`run_logged` initialize theirs. Top-level loop vars (`i`, `_fail_before`, `_iter_fn_rc`, `_iter_rc`) are assigned before use on every path |
| `$?` clobbering | v4 pattern `log "… rc=$?"` in else branches is correct only because expansion precedes the log call | kept where first-in-branch; footer loop captures rc into `_root_rc/_f0_rc/_f1_rc` immediately after each stat instead of relying on positional `$?` |
| arithmetic on unsanitized input | `FOOTER_ITERS` is new | numeric-sanitized with the same `case` idiom as the other knobs before first use (`:128`); `_footer_count` is case-guarded numeric before any `-gt` test |

### 2.2 Chosen create form and justification

Plain-file creation now uses the **subshell form**
`( : > "$path" ) 2>/dev/null`, chosen over the external form
(`cat /dev/null > "$path"`) because: (a) it needs no applet beyond
what the existing `/tmp` probe already relies on — `cat` is
preflight-checked, but the subshell form adds zero new guest
dependencies; (b) no second binary fork/exec on a path whose whole
point is surviving weird fs errors; (c) the parent shell observes
only the subshell's exit status, which is exactly the `if`
condition both call sites need; (d) it mirrors the v4 `/tmp`
writable probe idiom already proven in run 5 (preflight passed).
The `2>/dev/null` on the cgroup site is kept (per the rc-logging
rule below): rc is logged in both branches, and the preceding
unsuppressed `mkdir -p` prints the identical E2BIG errno for the
same path prefix on serial (run-5 line 433 is the template).

### 2.3 Stderr suppression audit

Removed `2>/dev/null` (errno text now lands on serial, rc already
logged): pseudo-fs mounts (`proc/sysfs/devtmpfs`), `mkdir -p /tmp`,
`mkdir -p "$_mp"` in `mount_f2fs`, `losetup -f` (stderr passes
through the command substitution to serial), `losetup -d` cleanups,
all six syzbot mkdirs, fallback mkdirs + tmpfs mount, the two
single `stat` attempts and `touch -a`, churn `printf >>`/`chmod`/
`stat`, overlay `mkdir`/`printf >`/`rm`/`rmdir` cycles, teardown
`umount`/`sync`/`losetup -d`, and the final `rm -f` of the hog and
image. `cp` and `gunzip` were already unsuppressed in v4; kept.

Kept, with rc logged in both branches and the text not being
evidence: sysctl subshell echoes (`panic_on_oops`, `drop_caches`
×2 — failure goes to `mark_fail`/log), the `/tmp` probe subshell,
the cgroup subshell create (see §2.2), pressure `dd` (rc
124/0/other logged; dd record-count spam is not evidence),
`command -v` probes, `grep … /proc/filesystems|mounts` probes
(success output still prints to serial as evidence; failure is
re-checked loudly by the adjacent `-q` test / leak logic), the
leak-check `awk` (failure is indistinguishable from "not mounted"
only if awk vanished, but awk is preflight-verified present), and
footer-churn stats (§5, aggregated rc counts — 900 identical
failure lines would flood serial without adding information).

## 3. Task 2 — mount opts

`F2FS_MOUNT_OPTS` (`repro-f2fs.sh:99`), built once and used
verbatim for both execution and logging:

```
fault_injection=174,fault_type=3931788,lazytime,active_logs=4,noinline_xattr,nobarrier,user_xattr,mode=lfs,alloc_mode=default
```

- loop-opt rung: `mount -t f2fs -o loop,$F2FS_MOUNT_OPTS <img> <mp>`
- losetup rung: `mount -t f2fs -o $F2FS_MOUNT_OPTS <dev> <mp>`
- exact command logged before each attempt (`:259`, `:272`); the
  `starting …` line also logs `f2fs_opts=…` (`:762`).
- spellings verified against this tree's `fs/f2fs/super.c` param
  tables before use: `active_logs` (s32, valid 2/4/6 per
  `f2fs.h`), `noinline_xattr` (flag_no of `inline_xattr`),
  `nobarrier` (flag_no of `barrier`), `user_xattr` (flag_no),
  `mode=lfs` (`f2fs_param_mode`), `alloc_mode=default`
  (`f2fs_param_alloc_mode`). Fault pair unchanged
  (174 / 3931788 = 0x3bfe8c, the console pair the checker
  attributes on).

## 4. Task 3 — directory fallback ladder

Order per iteration (all rc/errno now on serial):

1. **(a) Strong path**: `mkdir` lower/upper/work/mnt/my_configfs/sys
   on the f2fs root, tracking `_lower_ok/_upper_ok/_work_ok/_mnt_ok`.
2. **(b) Fallback**: if any quadruplet member is missing — brief
   trigger is upper/work (the load-bearing pair); v5 triggers on the
   union lower/upper/work/mnt because the overlay mount needs all
   four (a superset, stated here deliberately) — the whole quadruplet
   is recreated at `/tmp/ovl-$i`: `mkdir -p` base, best-effort
   `mount -t tmpfs tmpfs /tmp/ovl-$i`, then
   `mkdir -p …/{lower,upper,work,mnt}`. Loud line, verbatim brief
   text plus the four ok-flags:
   `overlay dirs fallback: tmpfs (upper NOT on f2fs — producer weakened, logged) base=/tmp/ovl-$i lower_ok=… upper_ok=… work_ok=… mnt_ok=…`
3. **(c) Ladder**: `mount_overlay_ladder <ovl_base>` — signature
   changed from `<f2fs_mountpoint>` to the quadruplet base; target
   is `<base>/mnt`, dirs are `<base>/{lower,upper,work}`. No
   hardcoded `$_mp/…` paths remain in the ladder, churn or teardown
   (all go through `$_ovl_base`). Each ladder rung logs its exact
   mount command before attempting.

Two deliberate strengthenings beyond the literal brief, both logged:

- **tmpfs mount on the fallback base.** `/tmp` in this initramfs is
  ramfs rootfs (nothing mounts tmpfs there — checked
  `make-initramfs.sh` /init), and ramfs has no xattr support, which
  overlay `index=on`/`uuid=off` handling wants on the upper dir.
  Mounting tmpfs on `/tmp/ovl-$i` (xattr-capable) gives the fallback
  ladder a real chance at rungs 1–2; failure degrades to ramfs dirs
  with a loud log and the ladder decides. The mount is torn down in
  teardown (`_ovl_tmpfs` flag, initialized with all locals) and
  leak-checked like every other mount.
- **Leak check covers all three mounts** (f2fs `$_mp`, overlay
  `$_ovl_base/mnt`, tmpfs `$_ovl_base`): any survivor `mark_fail`s
  and returns 1 from the iteration (caller stops, as in v4). The
  fallback scratch dirs are `rm -rf`'d only when nothing is mounted
  on them.

Fail-flag semantics (brief §5): f2fs mount failure and overlay
failure after the full ladder still `mark_fail`; the tmpfs fallback
itself does **not** — it is the logged degraded success path. If
the fallback dirs or the ladder fail on top of it, that failure
`mark_fail`s as before.

## 5. Task 4 — footer accumulation on the long-lived mount

After the mkdirs/fallback selection, root stat and atime touch —
i.e. after mount, before overlay — the script stat-churns the one
mount that stays alive for the whole iteration:

- **Loop**: `FOOTER_ITERS` (default 300, env `F2FS_FOOTER_ITERS`,
  numeric-sanitized) iterations of `stat $_mp`, `stat $_mp/file0`,
  `stat $_mp/file1`. Root is ino 3 (iget/node-cache footer-sanity
  path); file0/file1 are the root-child names from fix4-image §2.4
  whose lookups traverse the corrupted depth (failures expected).
- **Logging**: iter0 logs the three rc's individually; every 50
  iters a progress line logs the aggregate ok/fail counts per path
  plus the dmesg footer count; a summary line
  (`footer churn done iters_done=… root_ok=… file0_fail=… footer_count=… footer_seen=…`, `:557`)
  closes it. Per-iter stderr is aggregated (see §2.3).
- **dmesg polling**: `dmesg | grep -c 'inject inconsistent footer'`
  every 50 iters and once at the end. `grep` is preflight-verified;
  `dmesg` is soft-checked with `command -v` inside the loop (it is
  in make-initramfs' symlink list but not its `required_applets`
  verify list, and that builder is out of edit scope here — a hard
  preflight failure for a diagnostic poller would be wrong). The
  loop is **capped by count, never by polling success**: absent/
  failing dmesg → count 0 → loop still ends at 300. If the count
  goes >0, churn stops early (logged) so no time is wasted past
  the proven firing; the mount otherwise continues to the cgroup
  and overlay steps.
- **Purpose**: accumulate the per-sbi `time_to_inject` counter past
  174 **within one mount lifetime**. Run-4/5 mounts lived ~1.2 s
  with 10–50 footer-eligible calls each and the counter resets per
  mount (audit3 B2, forensics §5 rank 2: 0 firings / 867 mounts).
  300 iters × up to 3 eligible calls is up to ~900 chances on one
  sbi — whether stat actually reaches footer sanity each time is
  an empirical question run 6 answers from the ok/fail aggregates
  and `footer_count` (§8).

## 6. Validation performed (no build, no boot — per permissions)

- **Syntax**: MSYS2 `bash -n` rc=0 and `sh -n` rc=0 on
  `repro-f2fs.sh` (`D:\MSYS2\usr\bin\bash.exe`,
  `PATH=/usr/bin:/bin` inside), re-run after the last edit.
- **Fatal-pattern grep**: `grep -n ': >'` → exactly 2 code hits,
  both subshell-wrapped (`:186` /tmp probe, `:589` cgroup create);
  `: >>` → 0. `grep -n '\bexit\b'` → comments only, no code.
- **Synthetic ash-survival test** (executed under MSYS2 `sh`,
  non-interactive; harness + child shells, scratch removed after):
  - OLD v4 form in a child shell: error printed, **neither the else
    branch nor the following echo ran**, child rc=1 — the run-5
    death reproduced in miniature.
  - NEW v5 subshell form: `NEW_ELSE` + `NEW_SURVIVED` printed,
    rc=0 — the shell survives the identical failing redirect.
  - `printf >>` failing redirect (regular builtin): else branch +
    survived, rc=0 — churn form confirmed safe.
  - `set -u` guarded-shift snippet: guard returns 2 without shift,
    normal 2-arg shift works, shell survives.
  Caveat stated honestly: MSYS2 `sh` is a dash-semantics shell, not
  busybox ash; but the special-builtin fatal rule is POSIX-level,
  and run 5's own serial is the busybox-ash proof of the old form.
- **Tree state**: `git status --short` shows only
  `M ci/scripts/repro-f2fs.sh` and this findings file (untracked);
  `git diff --stat` = 1 file. `check-log.sh` diff empty.

## 7. Checker compatibility (unchanged `check-log.sh`)

v5 keeps v4 iteration semantics exactly: `iteration N finished
rc=0` only when the fail flag stayed clear for that iteration
(the `_iter_rc` forcing), `F2FS-REPRO: done` only if `fail_flag==0`
after all iterations, leaked mount stops the loop. The tmpfs
fallback does not set the fail flag (§4), so `done` + rc=0×3 remain
reachable on the degraded path — the patched leg can still satisfy
the checker's done/rc=0 gates if a warn fires. The baseline
(expect-crash) leg is unaffected by iteration markers. No checker
line was edited; its gates (arming `rate: 174`, BUG co-location /
distinct post-evict warn, done, `finished rc=0` ≥2) are all still
producible by this script: arming prints per f2fs mount as before.

## 8. Assumptions for run 6 (each falsifiable in serial)

1. **Busybox mount opt passthrough for the new fragments.** Run 5
   proved passthrough for `fault_injection`/`fault_type`/`lazytime`
   (arming printed). The v5 additions ride the same `-o` string;
   if busybox mangles one, the logged exact command + a loud mount
   failure (both ladder rungs share the opts → `mark_fail`) make
   it obvious. Kernel-side spellings verified (§3).
2. **Does `active_logs=4` change root-dir allocation?** Open by
   design: with `active_logs != 4` f2fs can place dentry and data
   blocks in different curseg types (`segment.h`); `=4` may change
   where a *new* root dentry block would be allocated — but the
   existing root block 5633 is beyond EOF regardless, and the
   E2BIG may come from the depth (`0xFFFFFFFF` → huge level) rather
   than allocation. Run 6 settles it from the per-mkdir rc table:
   all-fail as in run 5 → strong path still impossible, fallback
   carries the run; any `mkdir rc=0` → active_logs (or the longer
   mount lifetime) changed root behaviour, and the strong path
   engages automatically.
3. **Footer accumulation actually reaching 174.** Depends whether
   repeated `stat` of the cached root inode re-enters footer
   sanity, and whether file0/file1 lookups die at the root dentry
   read before any iget. The aggregates + `footer_count` polls
   measure exactly this; a `footer_seen=1` with `file0_fail=300`
   still counts as the experiment having run.
4. **dmesg applet presence.** Symlinked by make-initramfs but not
   in its required list; soft-checked (§5). Absence degrades
   polling only.
5. **tmpfs mount + overlay-on-tmpfs in the guest.** tmpfs support
   is not preflight-asserted (no builder edit in scope); the mount
   is best-effort and logged either way, and even the ramfs
   degradation still reaches the ladder. `index=on` on tmpfs upper
   is the expected-good case.
6. **300×3 stats fit the TCG budget.** Counted at 15 s/iter in §9;
   run-6 serial timestamps at the progress lines will show the
   real rate. `F2FS_FOOTER_ITERS` can tune it without a rebuild.

## 9. Budget recount

Watchdog 480 s (guest), host QEMU_TIMEOUT 900 s (TCG inflation).
Per-iteration worst-case allowance `PER_ITER_BUDGET_SECS=140`
(up from v4's 120; the script self-checks
`iterations × per_iter_budget < watchdog` and `mark_fail`s if not):

| term | allowance |
|---|---|
| gunzip fresh image | 15 s |
| f2fs mount (both rungs) | 10 s |
| mkdirs + fallback + stat/touch/cgroup | 10 s |
| **footer churn (new)** | **15 s** |
| overlay ladder (3 rungs + tmpfs mount) | 15 s |
| churn cycles | 20 s |
| pressure dd (hard `timeout` cap) | 20 s |
| prune/teardown/umount/drop_caches | 30 s |
| rounding | 5 s |
| **total × 3 iterations** | **420 s < 480 s watchdog** (60 s headroom) |

Uncountable remainder unchanged in kind from v4: a mount/umount
stuck in D-state is bounded loudly by the watchdog, not by this
arithmetic.

## 10. Changes list (v4 → v5, `repro-f2fs.sh` only)

1. Header: v5 sequence, run-5 death note, fallback + footer churn,
   budget 140, no-`exit`/init-locals contract.
2. `F2FS_MOUNT_OPTS` constant (§3); `mount_f2fs` logs exact cmds,
   unsuppressed `mkdir -p`/`losetup`, loud `losetup -d` cleanup.
3. `mount_overlay_ladder <ovl_base>` signature; per-rung exact-cmd
   logs; all paths base-relative.
4. `run_iteration`: 30+ initialized locals; per-dir mkdir tracking;
   tmpfs quadruplet fallback (§4); footer churn (§5); cgroup
   create subshell form (§2.2); churn/teardown on `$_ovl_base`
   with unsuppressed errno; subshell sysctl echoes; tmpfs-base
   umount; 3-mount leak check; fallback scratch cleanup.
5. `run_logged`: `$# < 2` guard before the special-builtin `shift`.
6. Preflight/pseudo-fs: unsuppressed mounts and `mkdir -p /tmp`;
   `/tmp` probe comment documents why the subshell form is
   load-bearing; budget text 420 s.
7. `FOOTER_ITERS` knob (default 300) + numeric sanitization;
   `starting …` line logs `footer_iters` and `f2fs_opts`.
8. Everything else v4 semantics: press
...[truncated 260 chars]