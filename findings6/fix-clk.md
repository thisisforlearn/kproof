# fix-clk — rate-range rollback fix + KUnit harness (wave 6)

Status: patch + test patch + harness wiring complete; CI proof pending
(20-leg run after commit a845d4a+). The original implementer agent was
quota-killed mid-validation; the main agent finished validation:
`git apply --check` clean (fix, test, pinctrl), checkpatch --strict
0 errors/0 warnings on clk fix (9 lines), clk test (51 lines) and
pinctrl fix (23 lines); 20 matrix legs counted in workflow YAML;
synthetic checker logs 4/4 after fixing the clk-fail all-ok guard
(BUG: CLK_SUITE_OK_RE matched inside "not ok ... - clk-range-test";
guard now also requires lib_not_ok_count==0, mirroring sbitmap).

- Fix: patches/clk-rate-range-fix.patch
  (clk_set_rate_range_nolock rollback of min/max_rate on -EINVAL)
- Tests: patches/clk-rate-range-test.patch
  (clk_range_test_disjoint_rollback in existing clk KUnit suite)
- Harness: build-kernel clk case (COMMON_CLK+KUNIT+CLK_KUNIT_TEST,
  already committed in a845d4a sweep), check-log expect-clk-pass/fail,
  workflow clk legs (baseline=test-only expect-clk-fail,
  patched=fix+test expect-clk-pass), ci/README clk section.
- Duplicate gate: GitHub merged-commit search 0 hits for
  clk_set_rate_range_nolock rollback; lore/PatchWork recheck owed
  (browser disconnected at triage time) before any submission email.
