# fix-clk-email — clk rate-range rollback email draft (2026-12-15)

Created: `report/clk-rate-range-email.txt` (not sent). No other files
modified; scratch only under `artifacts/tmp-clkemail/`.

## Subject / recipients

- Patch subject (`patches/clk-rate-range-fix.patch`, line 4):
  `clk: roll back min/max_rate on failed clk_set_rate_range_nolock()`
- Email subject (line 6, exact match with `[PATCH] ` prefix):
  `[PATCH] clk: roll back min/max_rate on failed clk_set_rate_range_nolock()`
- MAINTAINERS `COMMON CLK FRAMEWORK` (`linux/MAINTAINERS:6660-6664`):
  M Stephen Boyd <sboyd@kernel.org>, M Brian Masney
  <bmasney+clk@redhat.com>, M Jerome Brunet <jbrunet+clk@baylibre.com>,
  L linux-clk@vger.kernel.org.
- Headers: To Stephen Boyd; Cc Brian Masney, Jerome Brunet,
  linux-clk@vger.kernel.org, linux-kernel@vger.kernel.org
  (format follows `report/lib-bitmap-email.txt` /
  `report/intel-qep-email.txt` precedents).

## Evidence — run 49491561162 (downloaded, not invented)

- Run: https://github.com/thisisforlearn/kproof/actions/runs/49491561162
  (`gh run view` conclusion `success`; jobs `clk patched` ID
  152359253407 and `clk baseline` ID 152359253668 both green).
- Downloaded with `TMP`/`TEMP=D:\bugs-in-linux\artifacts\tmp`:
  `gh run download 49491561162 -n serial-clk-baseline/-patched`
  into `artifacts/tmp-clkemail/baseline|patched/serial.log`.
- Baseline KTAP (timestamps stripped, text verbatim):
  - `# clk_range_test_disjoint_rollback: EXPECTATION FAILED at drivers/clk/clk_test.c:1546`
  - `Expected clk_set_rate(user1, 1500) == 0, but`
  - `clk_set_rate(user1, 1500) == -22 (0xffffffffffffffea)`
  - `# clk_range_test_disjoint_rollback: EXPECTATION FAILED at drivers/clk/clk_test.c:1551`
  - `Expected rounded <= 2000, but` / `rounded == 3000 (0xbb8)`
  - `not ok 4 clk_range_test_disjoint_rollback`
  - `# clk-range-test: pass:11 fail:1 skip:0 total:12`
  - `not ok 13 clk-range-test`
- Patched KTAP:
  - `ok 4 clk_range_test_disjoint_rollback`
  - `# clk-range-test: pass:12 fail:0 skip:0 total:12`
  - `ok 13 clk-range-test`

These exact fragments are quoted (wrapped) in the Testing paragraph.

## Duplicate status (findings only — NOT in email body)

Per main-agent lore check 2026-12-15 handed to this drafter (not
independently re-queried here): query for `clk_set_rate_range_nolock`
found no rollback fix; Chuan Liu's Jan-2026 "clk: Ensure correct
consumer's rate boundaries" is a distinct older series and the bug
persists in-tree. This supersedes the "lore recheck owed" note in
`findings6/fix-clk.md`. No duplicate claim is made in the email.

## Construction / verification

- Assembled programmatically (`artifacts/tmp-clkemail/assemble.py`)
  from the patch file to preserve tabs/verbatim text.
- Body: patch body verbatim (34 lines, Signed-off-by excluded then
  reinserted verbatim after Testing).
- Testing paragraph: max line length 66 (limit 75), cites run URL,
  baseline+patched KTAP above, harness link, and
  `checkpatch --strict: 0 errors; git apply --check clean.`
  (checkpatch/apply sourced from `findings6/fix-clk.md` main-agent
  validation: 0 errors/0 warnings; perl is unavailable in this
  shell, so checkpatch was not re-run here).
- Diffstat: ` drivers/clk/clk.c | 2 ++` /
  ` 1 file changed, 2 insertions(+)` (verified: exactly two `+` lines).
- Verified by script assertion: email diff section ==
  patch diff section (line-for-line, LF-normalized); patch body is a
  verbatim substring in order body < Testing < Signed-off-by < `---`.
- Only line >75 cols in the whole email is the Subject header (82
  chars including `Subject: `), mandated to match the patch subject
  exactly. All other template lines are patch-verbatim (<=75).
- F1 background: `findings6/clk-hunt.md` §1 / `findings6/fix-clk.md`.
