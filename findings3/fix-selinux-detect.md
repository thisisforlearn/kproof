# SELinux leak detection robustness — slab diagnostics, kmemleak polling, checker tolerance (FIXER)

**Date:** 2026-12-11. **Design source:** `findings3/selinux-leak-ci.md` §3–5, `findings3/fix-selinux-harness.md`. **Evidence:** CI run `48759285163`, both SELinux legs: trigger perfect (100× `LOAD_ATTEMPT … WRITE_RC=-22`, helper sha/summary OK, done marker present), but both slab snapshots printed `SLAB-BEFORE/AFTER: MISSING` and `KMEMLEAK-REPORT-LINES: 0`; checker correctly failed both legs INCONCLUSIVE at slab parse. **Scope:** edited only `ci/scripts/repro-selinux-leak.sh` and the SELinux sections of `ci/scripts/check-log.sh`; this file added; synthetic scratch under `artifacts\tmp-selinux-detect\` (gitignored). No kernel/patch/workflow changes, no build, no QEMU run, no commit/push.

**Verdict: detection hardened as assigned — the next CI run will either PASS each leg on kmemleak evidence (with an explicit slab WARNING if slabinfo stays unparseable) or fail INCONCLUSIVE with guest-side diagnostics that name the actual cause.** The one deliberate weakening vs `findings3/selinux-leak-ci.md` §5.2 is documented in §3 below: slab delta is now corroboration-when-parseable, not a hard gate, because run 48759285163 proved it can be unavailable while everything else is perfect.

---

## 1. Root-cause hypotheses, ranked

### 1.1 `SLAB-BEFORE/AFTER: MISSING` on both legs, even after 100 triggers

What is proven: the trigger reached the intended parser path 100 times per leg. That path inserts one commons entry via `symtab_insert → __hashtab_insert → kmem_cache_zalloc(hashtab_node_cachep, …)` (`security/selinux/ss/hashtab.c:57`) *before* the failing classes `size_check`; a NULL cache pointer would oops, not return `-EINVAL` 100×. And `hashtab_node_cachep = KMEM_CACHE(hashtab_node, SLAB_PANIC)` runs unconditionally in `selinux_init()` (`security/selinux/ss/hashtab.c:196-198`, called at `security/selinux/hooks.c:8000`). So a `hashtab_node` cache **exists** in `slab_caches` in the CI guest. The old guest script suppressed every error (`grep … 2>/dev/null || true`), so `MISSING` conflated three different worlds:

| Rank | Hypothesis | For / against (evidence in tree today) | How the new diagnostics decide it |
|---|---|---|---|
| H1 (most likely) | `/proc/slabinfo` not readable/available in the guest at all: file registered only `#ifdef CONFIG_SLUB_DEBUG` (`mm/slab_common.c:1122`, `slab_proc_init:1249-1254`) and `proc_create` needs `CONFIG_PROC_FS`; or the `mount -t proc` itself failed | `CONFIG_SLUB_DEBUG` is asserted `=y` post-olddefconfig (`ci/scripts/build-kernel.sh:230`; it is `def_bool SLUB && SYSFS && !SLUB_TINY`, so this also proves `SLUB=y`), but `CONFIG_PROC_FS` is only forced (`build-kernel.sh:226`), **not** in the assert list — a defconfig drift dropping it would build silently and kill exactly this file. A failed proc mount would also print nothing else distinctive in the old script beyond one `mount proc failed` log line easy to miss | `SLABINFO-LS:` captures `ls -l /proc/slabinfo` **including stderr text** (missing file ⇒ error sentence; present ⇒ `-r-------- …` line); `SLABINFO-HEAD:` shows whether the seq file yields the `slabinfo - version: 2.1` header at all |
| H2 | Cache line present but name/format differs from `^hashtab_node ` in the CI kernel (renamed/merged/accounting-suffixed cache, or a format variant) | In-tree format is `seq_printf("%-17s %6lu %6lu %6u …", s->name, …)` (`mm/slab_common.c:1161-1163`), so `hashtab_node` + padding + space should match `^hashtab_node ` — but that assumes the CI kernel prints this tree's format and name verbatim | `grep -i hashtab` (BEFORE and AFTER) logs the **full matching lines as `SLABINFO-HASHTAB:`** regardless of anchor/case/padding; H2 becomes directly visible, and if the line exists the marker grep can be re-aimed in a follow-up |
| H3 (least likely) | Busybox `grep '^hashtab_node '` applet semantics (anchor handling) differ | Same applet family already greps `/proc/slabinfo`… in no other leg; pattern is plain BRE, low suspicion | H2's `grep -i hashtab` succeeding while the anchored marker grep fails would isolate exactly this |

Note the ordering logic: because cache *existence* is proven by the perfect trigger, H1 (availability) outranks H2 (format) — if the file were readable and formatted as in-tree, the old grep would have matched.

### 1.2 `KMEMLEAK-REPORT-LINES: 0` on the baseline leg

| Rank | Hypothesis | Evidence / mechanism | Fix applied |
|---|---|---|---|
| K1 (most likely) | Timing/contention under TCG: the old fixed `sleep 2 ×2` expired before any scan had *reported*. A manual `echo scan` is synchronous in-kernel (`mm/kmemleak.c:2448-2449`, under `scan_mutex`; the scan is a full pass **plus** a confirm pass, `kmemleak.c:2076,2091`), but it takes `mutex_lock_interruptible(&scan_mutex)` (`kmemleak.c:2404`) — behind the auto-scan thread's own slow TCG scan (`kmemleak_scan_thread`, `kmemleak.c:2159`) — and the old script read the report after fixed sleeps regardless of whether a scan had completed | Report §3.3 already flagged conservative-scan lag; 2 s×2 is far inside a contended double-scan under emulation | Polling (§2): up to 18 × (`echo scan` + sleep 5 + `wc -l`), break on first non-empty report, every round logged as `KMEMLEAK-POLL: try=N lines=M` |
| K2 | Stale-pointer false negative (report §3.3): orphans are still pointed-to by the just-freed `newpolicy` slot at first scans, so they scan as referenced; only later slot reuse orphans them for real | Follows the leak anatomy in report §1/§3.1; each of the 100 attempts already overwrites the prior slot, but the *last* freed slot still holds the last set at dump time in the old script's timeline | Same polling: the 5 s spacing + intervening `wc`/scan activity reuse the freed slot across rounds, so a later scan is the first one that can see the final set unreferenced |
| K3 | Kmemleak not actually scanning/reporting (disabled → `echo scan` returns `-EPERM`, `kmemleak.c:2416-2419`; or pool exhaustion warning, `kmemleak.c:522`) | Pool is raised to 100000 and the guest is minimal, so exhaustion is unlikely; disablement would have logged `kmemleak scan (round N) failed` in the old script (its presence/absence in run 48759285163 is not in the evidence summary) | Poll logs each failed scan immediately (`kmemleak poll scan failed (try=N)`); checker now requires the numeric `KMEMLEAK-REPORT-LINES` marker on the patched leg, so a never-ran scan can no longer masquerade as "0 hits" there |

Honest nuance on K1: polling does not speed up any single scan. It retries across the contention/stale-pointer window instead of betting the verdict on two fixed 2-second sleeps — which is precisely the bet that lost on both legs of run 48759285163.

---

## 2. Guest changes (`ci/scripts/repro-selinux-leak.sh`)

Trigger path, mounts, setup asserts, `echo clear`, dump section, and done-marker semantics are **byte-identical in behavior** to before; only detection instrumentation and timing changed.

1. **Slab diagnostics (BEFORE point, `repro-selinux-leak.sh:135-160`):** bracketed by `SLABINFO-DIAG-BEFORE-BEGIN/END`: `SLABINFO-LS: $(ls -l /proc/slabinfo 2>&1)` (stderr captured, so absence is a readable sentence, not silence), full `grep -i hashtab /proc/slabinfo` matches each logged as `SLABINFO-HASHTAB: <line>` (or `SLABINFO-HASHTAB: (no matching lines)`), and `head -3 /proc/slabinfo` lines logged as `SLABINFO-HEAD:` (or `(unavailable)`). The original `SLAB-BEFORE:` marker line (exact cache line, or `MISSING`) follows unchanged.
2. **Slab diagnostics (AFTER point, `repro-selinux-leak.sh:222-237`):** same `grep -i hashtab` block between `SLABINFO-DIAG-AFTER-BEGIN/END`, then the unchanged `SLAB-AFTER:` marker.
3. **Kmemleak polling (`repro-selinux-leak.sh:179-202`):** replaces the two fixed `sleep 2` scans. `sync`, then up to **18 rounds**: `echo scan` (failure logged per round), `sleep 5`, `wc -l` count (leading blanks stripped in pure shell so either `wc` flavour parses), log `KMEMLEAK-POLL: try=N lines=M`, break when `M > 0`. Sleeps total ~90 s; on the patched leg the count stays 0 and the full budget runs before the (unchanged) dump, which re-counts and logs `KMEMLEAK-REPORT-LINES:` as before.
4. **Watchdog 240 → 480 s (`repro-selinux-leak.sh:77`), budget recounted in the header comment:** mounts/asserts a few seconds + a few full `/proc/slabinfo` generations for diagnostics + trigger ~10 s native (generous under TCG) + polling ~90 s of sleeps *plus* the synchronous scan time inside each `echo scan` + serial dumps (a baseline report is thousands of lines under TCG). Host side is covered: the workflow sets `QEMU_TIMEOUT=900` (`.github/workflows/kproof-verify.yml:269`), which must also absorb boot — previous run's boot+trigger already fit inside the old 240 s watchdog, so 480 s of guest work plus that boot stays well under 900 s.

Applet note: `ls` and `head` are already in `make-initramfs.sh`'s busybox symlink superset (`ci/scripts/make-initramfs.sh:170`); they are not (yet) in the workflow's `EXTRA_REQUIRED_APPLETS` assert list, which is outside this assignment's permitted files. Every diagnostic command is stderr-captured/guarded in a `set -u`-only script, so worst case (applet absent in a nonstandard busybox) degrades to a logged `(no matching lines)`/`(unavailable)` line and the run continues — it cannot take the driver down. Standard `busybox-static` includes both applets.

## 3. Checker changes (`ci/scripts/check-log.sh`, SELinux sections only)

Header comment and `selinux_common_checks` + the two mode verdicts updated; BAR/KUnit code and all other gates (done marker, `WRITE_RC=-22 count=100` summary, exactly-100 attempts, no deviating attempt, BEGIN/END dump presence, block-wise hit counting) are unchanged.

- **Slab tolerance (`check-log.sh:267-285`):** snapshots parsed as before (last occurrence wins). If either is MISSING/unparseable, `selinux_delta=missing` sentinel with `selinux_slab_missing=1` instead of the old immediate FAIL. Evidence line prints `slab … unavailable (before='…' after='…', delta missing)` in that case.
- **Report-lines marker, both modes (`check-log.sh:287-297`):** no `KMEMLEAK-REPORT-LINES:` line at all ⇒ FAIL INCONCLUSIVE in common checks (scan infrastructure never produced a report). The numeric value is captured as `selinux_report_lines` (empty if the marker is present but non-numeric, e.g. `MISSING`).
- **`expect-leak` (baseline) (`check-log.sh:384-404`):** PASS requires hits ≥ 1 **and** (delta ≥ 50 when parseable; when missing, hits alone pass). Missing-delta PASS is preceded by the explicit stdout line `WARNING: slab delta unavailable, verdict on kmemleak only`. Zero hits remains INCONCLUSIVE regardless of delta — slab alone still never passes baseline.
- **`expect-noleak` (patched) (`check-log.sh:405-428`):** PASS requires hits == 0 **and** a present numeric report-lines marker **and** (delta == 0 exactly when parseable; when missing, hits + marker pass with the same WARNING line). Present-but-non-numeric marker ⇒ INCONCLUSIVE FAIL (0 hits would be indistinguishable from a scan that never ran). Parseable nonzero delta still fails exactly as before — no tolerance was added where the datum exists.

Deliberate deviation from report §5.2, for the record: §5.2 made slab delta a hard gate on both legs. Run 48759285163 shows that gate failing on *both* legs for reasons unrelated to the leak (trigger perfect), which would keep CI red for a harness-availability bug while the per-leg kmemleak evidence (present-and-attributed on baseline; absent-after-real-scans on patched) is actually sufficient to discriminate the fix. The WARNING line keeps the waiver loud in every affected CI log, and the guest diagnostics (§2) are designed to make the waiver temporary: once the `SLABINFO-*` lines show why the snapshot is missing, fixing that (config/mount/format) restores the strict gate with no checker change.

## 4. Validation (2026-12-11, scratch `artifacts\tmp-selinux-detect\`, MSYS2 bash `PATH=/usr/bin:/bin`)

| Check | Result |
|---|---|
| `bash -n ci/scripts/check-log.sh`; `sh -n` + `bash -n` on `repro-selinux-leak.sh` | **all OK** |
| Poll-loop simulation: actual loop text extracted from the shipped guest script (only the kmemleak path substituted, `sleep`/`echo scan` stubbed to emulate the kernel side) | baseline-like: breaks at `try=2 lines=3`; patched-like: full budget `try=1..18 lines=0` — both as designed (`simulate_poll.sh` / `.out`) |
| (a) baseline-style synthetic (hits present, both slab snapshots `MISSING`, report-lines 8) | `expect-leak` **PASS** with `WARNING: slab delta unavailable…` (warn=1); `expect-noleak` FAIL (hits) |
| (b) patched-style synthetic (hits 0, `KMEMLEAK-REPORT-LINES: 0`, slab `MISSING`) | `expect-noleak` **PASS** with WARNING; `expect-leak` FAIL INCONCLUSIVE (0 hits) |
| (c) broken-infra synthetics (no `KMEMLEAK-REPORT-LINES:` marker; hit-variant and clean-variant) | **both modes FAIL INCONCLUSIVE** in both variants |
| Extras: patched-style with non-numeric `KMEMLEAK-REPORT-LINES: MISSING` ⇒ `expect-noleak` FAIL INCONCLUSIVE; partial slab (before `MISSING`, after parseable) with hits ⇒ `expect-leak` PASS + WARNING (sentinel on either missing) | as designed |
| (d1) Regression: previous SELinux synthetic suite (`artifacts\tmp-selinux-harness\logs`, 13 cases incl. small-delta, delta≠0 patched, deviating `WRITE_RC`, missing summary/done) | **13/13 as expected** (old logs carry `KMEMLEAK-REPORT-LINES: 42`, so the new marker gate passes them; strict parseable-delta behavior unchanged) |
| (d2) Regression: KUnit pass/fail modes on the previous `kunit-pass.log` | pass→PASS, fail-mode→FAIL, unchanged |
| (d3) Regression: BAR modes, 3 drivers × {crash-pass, clean-pass, wrong-CR2-fail} on `artifacts\bar-harness-scratch\logs` | **9/9 as expected** (first run's 9 mismatches were an argument-order bug in my scratch runner, fixed and rerun) |
| **Total** | **34/34 cases OK**, runner exit 0 (`run_tests.sh` / `run_tests.out`) |
| Scope | `git status`: only `ci/scripts/check-log.sh`, `ci/scripts/repro-selinux-leak.sh` modified (+ this file; scratch gitignored). Kernel tree, patches, workflow untouched. No build/QEMU/commit performed |

## 5. What to read first in the next CI run

1. `SLABINFO-LS:` — error sentence ⇒ H1 (file/proc/config); `-r--------` listing ⇒ file exists, look further.
2. `SLABINFO-HEAD:` — missing header ⇒ seq file unreadable (H1); header present ⇒ file works, so H2/H3.
3. `SLABINFO-HASHTAB:` (before *and* after) — any hashtab-containing line ⇒ H2/H3 with the actual line in the log; `(no matching lines)` with a working head ⇒ the cache is listed under a name containing no "hashtab", and the follow-up is a full-slabinfo dump (not in this change's scope to add speculatively).
4. `KMEMLEAK-POLL:` rounds — rising `lines=M` ⇒ K1/K2 confirmed and handled; per-round `poll scan failed` ⇒ K3 (look for `-EPERM`/disabled hints around it); `lines=0` through all 18 rounds on the *baseline* leg with a parseable slab delta ≥ 50 would be inconsistent evidence ⇒ checker INCONCLUSIVE by design, and the kmemleak side (not the trigger) is the thing to investigate.

Residual risks knowingly accepted: (i) patched-leg CI runs now cost ~90 s+ of polling by design — that spent time *is* the "scan really ran" evidence, and the 480 s watchdog / 900 s host timeout were sized for it; (ii) a baseline PASS on hits alone (slab missing) trusts the block-wise backtrace attribution, which is the strongest signal available and is exactly what report §5.2 already required — only the corroborating delta is waived, loudly.
