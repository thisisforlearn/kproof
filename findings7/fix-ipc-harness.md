# kproof wave7 — harness for F1: `sem_undo` IPC-namespace keying proof

- Date: 2026-12-15. Kernel: `linux/` 7.4-rc6, snapshot `36727e33d`
  (same as `findings7/ipc-hunt.md` F1 / `findings7/fix-ipc-patch.md`,
  fix in `patches/ipc-sem-undo-ns-fix.patch`, reference only — not
  modified). Harness-only change: no kernel, patch, other-guest, or
  `make-initramfs.sh` edits; no commit/push/build/QEMU run.

## Verdict first — semid collision is deterministic

**Deterministic collision: YES (by construction, asserted at run
time).** `ipc_init_ids()` zeroes `seq`/`last_idx` per namespace
(`linux/ipc/util.c:115-127`) and `ipc_idr_alloc()` gives idx 0 on a
fresh IDR without bumping `seq` (`util.c:239-259`, gated at
`sem.c:574`), so the first set in namespace A and the first in
namespace B both get **semid 0** (`0 << shift = 0`). The helper
asserts `a == 0 && b == a` in both phases; any violation prints
`IPC-TRIGGER: INCONCLUSIVE semid mismatch ...` and exits 2, and the
checker **fails both modes** on that marker (loud, documented
below — never an auto-pass, never a create/RMID search loop, which
would need an idx wraparound).

## 1. What was added/edited

| File | Change |
|---|---|
| `ci/guest/ipc_semundo_trigger.c` (new) | Static trigger implementing variant A (primary semantic oracle) then variant B (KASAN oracle) as a second independent actor phase; userns-maps handshake, holder/observer `GETVAL` reporters, canonical `IPC-VARIANT-A/B:` value lines, INCONCLUSIVE exit 2. |
| `ci/scripts/repro-ipc.sh` (new) | Guest driver (selinux/ehci pattern): 180 s watchdog, mounts, `panic_on_oops=1` (subshell-guarded), `kproof_driver=ipc` require, preflight `/ipc_semundo_trigger` + `setsid`, `setsid` helper run, `TRIGGER_RC=` log, `done` only on helper rc 0. |
| `ci/scripts/build-kernel.sh` | `ipc` driver added (guard lists, chain comment, case): `SYSVIPC`+`IPC_NS`+`USER_NS`+`SYSFS`+`KASAN`+`KASAN_GENERIC` forced, `SLUB_TINY` disabled, all asserted `=y`. |
| `ci/scripts/check-log.sh` | New modes `expect-ipc-crash` / `expect-ipc-clean` + `ipc_common_checks`, KASAN anchored regex, header/usage docs. All existing modes untouched. |
| `.github/workflows/kproof-verify.yml` | Two `ipc` matrix legs after `led` (24 jobs total; all 22 existing legs unchanged and in order), "Compile IPC sem_undo trigger helper" step (`if: driver=='ipc'`, `gcc -static`, statically-linked check, binary not run on host), initramfs `elif ipc` (generic `REPRO_BINARY` + `REPRO_BINARY_DEST=ipc_semundo_trigger`, `EXTRA_REQUIRED_APPLETS="setsid cat"`), evaluate `elif ipc` dispatch. |
| `ci/README.md` | Legs-table rows, Pieces rows (`repro-ipc.sh`, `ipc_semundo_trigger.c`), build/checker mentions, new **IPC sem_undo namespace harness** section. |
| `ci/scripts/make-initramfs.sh` | **Not edited** — the generic `REPRO_BINARY`/`REPRO_BINARY_DEST` path (as on selinux/jffs2/ehci legs) packs `/ipc_semundo_trigger` with its static `ldd` check. |

## 2. Trigger sequence (report §4, implemented literally)

Main (initial namespace, creates **no** semaphore) forks an actor
per phase. The actor `unshare(CLONE_NEWUSER)`, signals main over a
pipe; main writes `/proc/<pid>/setgroups=deny`, `uid_map`, `gid_map`
(`0 <euid/egid> 1`); the actor proceeds, `unshare(CLONE_NEWIPC)` →
A. All pipes are created by main before the fork and kept across
`unshare` by every process (unused ends closed per role).

**Variant A (semantic oracle, no sanitizer needed):** holder forks
in A and blocks; actor `semget(IPC_PRIVATE,250,IPC_CREAT|0600)` →
`a`, `SETVAL` sem0=0, `semop{a=0,+1,SEM_UNDO}` (A sem0=1,
adj[0]=-1); `unshare(CLONE_NEWIPC)` → empty B; observer forks in
B; actor `semget(...,250,...)` → `b` (asserted `b==a==0`),
`SETVAL` sem0=5, `_exit(0)` — `exit_sem()` runs in B. Main reaps
the actor, signals holder/observer, reads their `GETVAL`s, prints
`IPC-VARIANT-A: A=<v> B=<v> SEMID_A=<a> SEMID_B=<b>`.
Correct `{A=0,B=5}`; baseline `{A=1,B=4}` (patch §4 exact oracle).

**Variant B (KASAN oracle) — included, after variant A, by
judgment:** it is reliably reachable in the same helper run.
`perform_atomic_semop` reads `un->semadj[sop->sem_num]` at
`ipc/sem.c:758` (slow path `:675`) *before* the range return at
`:761-762`, so even the garbage-read `-ERANGE` outcome is preceded
by the sanitizer report on the size-1 undo; `exit_sem` then reads
the same OOB range at `:2413`. B runs as a fresh second actor
phase (own `sem_undo_list`, own namespaces: A2 nsems=1 with the
+1/SEM_UNDO, B2 nsems=250 with `SETVAL` sem249=1 and
`semop(249,-1,SEM_UNDO|IPC_NOWAIT)`, rc+errno reported to main
before `_exit`), **only after** every variant A marker is flushed.
On patched, correct values are derived in-tree: fresh 250-slot
undo, sem249 1→0 with adj[249]=+1, at exit A2 sem0 1→0 and B2
sem249 0→1, i.e. `{A=0,B249=1,B_SEMOP_RC=0}`. Because variant A
reported first and the checker baseline leg needs no `done`,
baseline variant B fallout (recoverable report, or at worst a
later panic in the corrupted exit path) cannot mask the primary
verdict; because the phases share no actor state, patched variant
B cannot perturb variant A either.

Helper exit status: `0` iff both phases ran end to end (values are
**not** judged by the helper — baseline `{1,4}` also exits 0);
`2` = INCONCLUSIVE semid mismatch; `1` = setup failure. The guest
prints `done` only on rc 0.

## 3. Kernel config verification (in-tree, read-only)

- `SYSVIPC` `init/Kconfig:275` (bool, no deps); already
  `CONFIG_SYSVIPC=y` in `x86_64_defconfig:2`.
- `IPC_NS` `init/Kconfig:1235` (depends on `SYSVIPC ||
  POSIX_MQUEUE`, default y) — forced/asserted.
- `USER_NS` `init/Kconfig:1243` (default **n**) — forced/asserted,
  needed for the report's userns-maps actor pattern.
- **No `CONFIG_COMMON_IPC` exists** in `init/Kconfig` (verified by
  grep; the name is a confusion with `COMMON_CLK`).
- `KASAN` `lib/Kconfig.kasan:46` / `KASAN_GENERIC` `:89`
  (x86_64: `HAVE_ARCH_KASAN` selected at `arch/x86/Kconfig:197`;
  menuconfig needs `SYSFS && !SLUB_TINY` `:52`, `SLUB_TINY` is
  `mm/Kconfig:173`) — `SYSFS` forced, `SLUB_TINY` disabled,
  `KASAN`+`KASAN_GENERIC` asserted `=y`.
- SEM_UNDO semantics re-verified in `ipc/sem.c`: fast/slow reads at
  `:758/:675`, writes `:773/:679,712`; `exit_sem` wrong-namespace
  lookup `:2378`, re-find `:2392`, apply loop `:2411-2414`.

## 4. Checker design (`check-log.sh` ipc modes)

Shared gates (`ipc_common_checks`, both modes fail loud): an
`IPC-TRIGGER: INCONCLUSIVE` marker fails **both** modes ("reboot
fresh and re-run", never a verdict); a parseable last
`IPC-VARIANT-A: A=<a> B=<b>` line is required. KASAN signature is
the anchored kernel header
`BUG: slab-out-of-bounds in (perform_atomic_semop|exit_sem)`
(`perform_atomic_semop_slow` matches by prefix). Helper/guest
prose never prints that kernel form ("B-SEMOP" wording), so the
pattern cannot false-match the harness's own log lines.

- **`expect-ipc-crash` (baseline) PASS** iff variant A is exactly
  `{A=1,B=4}` **or** the KASAN report is present. Correct `{0,5}`
  with no report FAILS (fix leaked in / wrong kernel). Guest
  `done` **not** required (variant B baseline corruption may wedge
  or panic the guest after variant A reported).
- **`expect-ipc-clean` (patched) PASS** iff `{A=0,B=5}` **and**
  `KPROOF-REPRO: done` (guest prints it only on helper rc 0)
  **and** variant B line present with `{A=0,B249=1,B_SEMOP_RC=0}`
  **and** no IPC KASAN report **and** no `Kernel panic`.

## 5. Validation actually run (2026-12-15, this host; scratch in
`artifacts/tmp-ipcharness/`, removed afterwards)

```
bash -n ci/scripts/check-log.sh ci/scripts/build-kernel.sh \
        ci/scripts/repro-ipc.sh        -> BASH-SYNTAX-OK
gcc -fsyntax-only -Wall -Wextra -O2 ci/guest/ipc_semundo_trigger.c
  (MSYS2/mingw lacks sched.h unshare()/CLONE_NEW*; run with a
   scratch stub header declaring them -- CI's Linux gcc needs none)
                                     -> GCC-SYNTAX-OK-STUBBED
workflow YAML parse (PyYAML): 24 matrix legs, original 22 in
  original order, ipc legs exactly
  [{ipc,false,"false",""},{ipc,true,"true","ipc-sem-undo-ns-fix.patch"}]
  ipc compile step present, 17 steps total
```

Synthetic serial logs through `check-log.sh` (4/4 core cases):

| # | Fixture | Mode | Result |
|---|---|---|---|
| 1 | baseline variant A `{1,4}` + done | `expect-ipc-crash` | PASS rc0 |
| 1b | same | `expect-ipc-clean` | FAIL rc1 (cross-mode) |
| 2 | KASAN `BUG: slab-out-of-bounds in perform_atomic_semop…` in log | `expect-ipc-crash` | PASS rc0 (OR branch) |
| 3 | patched `{0,5}` + B `{0,1,rc0}` + done, no KASAN | `expect-ipc-clean` | PASS rc0 |
| 3b | same | `expect-ipc-crash` | FAIL rc1 (cross-mode) |
| 4 | INCONCLUSIVE semid mismatch (rc2, no done) | `expect-ipc-crash` **and** `expect-ipc-clean` | FAIL rc1 both — by design |
| — | patched values **without** `done` | `expect-ipc-clean` | FAIL rc1 (done gate) |

Regression (existing modes unaffected): synthetic `expect-led-pass`
and `expect-kunit-pass` logs both PASS rc0; unknown mode still
fails loud rc1. `git status` shows only this task's six permitted
files (4 edited, 2 new) plus this record; `patches/`, kernel tree,
and other guest scripts untouched.

Not done (per permissions): build, boot, QEMU run. First CI run
validates: (1) config asserts survive `olddefconfig`; (2) semid 0/0
collision as designed (INCONCLUSIVE makes any violation loud, not a
false pass); (3) generic KASAN redzones the `kvzalloc_flex`
requested size so `adj[249]` on the size-1 undo reports despite
slab-bucket rounding; (4) variant A markers precede any variant B
fallout on serial (pipe-synchronised + flushed). Residual risk: a
KASAN build is slower/heavier under TCG — the 180 s guest watchdog
and 900 s host timeout have wide margin for a syscall-only
sequence, and variant A (the primary oracle) does not depend on
the sanitizer at all.
