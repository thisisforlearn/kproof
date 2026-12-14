# rslib non-coprime prim fix — email draft (2026-12-14)

Deliverable: `report/lib-rslib-email.txt`.
Patch source: `patches/lib-rslib-prim-fix.patch` (body/diff reused
verbatim, see verification below). Format follows
`report/intel-qep-email.txt` and `report/plx-dma-email.txt`:
To/Cc/Subject headers, patch body, Testing paragraph,
Signed-off-by, `---`, diffstat, diff.

## Maintainer lookup (kernel READ-ONLY)

No `REED-SOLOMON` / `rslib` / `lib/reed_solomon` section exists in
`linux/MAINTAINERS` (searched for `reed_solomon`, `lib/reed`, section
headers containing reed/solomon/rslib — no hits; the only
solomon/Michael Reed hits are the unrelated SSD130X display and an
SGI person). The covering entry is:

```
LIBRARY CODE
M:	Andrew Morton <akpm@linux-foundation.org>
L:	linux-kernel@vger.kernel.org
S:	Supported
T:	git git://git.kernel.org/pub/scm/linux/kernel/git/akpm/mm.git mm-nonmm-unstable
F:	lib/*
```
(`linux/MAINTAINERS` lines 15342–15347)

Hence: `To: Andrew Morton <akpm@linux-foundation.org>`,
`Cc: linux-kernel@vger.kernel.org`. No more specific maintainer/list
exists for `lib/reed_solomon/reed_solomon.c`.

## Wording correction honoured

The patch body (verbatim in the email) does **not** claim an
indefinite/forever hang. It states the loop only terminates when
`iprim` overflows signed int (undefined behavior), after roughly
`2^31 / nn` iterations under `rslistlock`, yielding a garbage
`iprim` and a bogus codec. The Testing text says the same
accurately: baseline returns a bogus non-NULL codec; the search
terminates only via signed-overflow wrap. The word "forever" does
not appear in `report/lib-rslib-email.txt`. ("hang" appears only
inside the exact KTAP test name `rslib_prim_hang_rejected`.)

## Evidence downloaded and cited

Downloaded from run `49250068936` to
`artifacts\tmp-rsemail\` (with `TMP`/`TEMP=D:\bugs-in-linux\artifacts\tmp`):
`serial-rslib-baseline` and `serial-rslib-patched` artifacts;
exact KTAP extracted from each `serial.log`. (Run `49246629841`
was stated evidence in the task brief; only `49250068936` was
downloaded/inspected here, as instructed.)

Baseline (`serial-rslib-baseline/serial.log`, KTAP lines):

```
[    1.530232] KTAP version 1
[    1.535077]     # Subtest: rslib_prim
[    1.535242]     # module: rslib_prim_kunit
[    1.537993]     ok 1 rslib_prim_coprime_ok
[    1.566578]     # rslib_prim_hang_rejected: EXPECTATION FAILED at lib/reed_solomon/rslib_prim_kunit.c:73
[    1.566578]     Expected worker->rs == ((void *)0), but
[    1.566578]         worker->rs == ff3eba1bc129f1c0
[    1.566578]         ((void *)0) == 0000000000000000
[    1.567462]     not ok 2 rslib_prim_hang_rejected
[    1.567520] # rslib_prim: pass:1 fail:1 skip:0 total:2
[    1.567644] not ok 1 rslib_prim
```

i.e. coprime case ok; non-coprime case: expected NULL
(`((void *)0)`) but got the bogus non-NULL pointer
`ff3eba1bc129f1c0` — consistent with garbage-`iprim` codec built
after the signed-overflow wrap, not a forever-hang.

Patched (`serial-rslib-patched/serial.log`, KTAP lines):

```
[    1.551013] KTAP version 1
[    1.556078]     # Subtest: rslib_prim
[    1.559556]     ok 1 rslib_prim_coprime_ok
[    1.562219]     ok 2 rslib_prim_hang_rejected
[    1.562266] # rslib_prim: pass:2 fail:0 skip:0 total:2
[    1.562328] # Totals: pass:2 fail:0 skip:0 total:2
[    1.562415] ok 1 rslib_prim
```

In the email Testing block these lines are cited without the
serial timestamps and wrapped at ≤75 columns (the
`EXPECTATION FAILED at lib/reed_solomon/rslib_prim_kunit.c:73`
line is split after "at" to satisfy the 75-column limit; all
other cited KTAP lines appear verbatim). The Testing block also
cites run `49250068936`
(`https://github.com/thisisforlearn/kproof/actions/runs/49250068936`),
`checkpatch --strict: 0 errors; git apply --check clean.` (per
`findings5/fix-rslib-patch.md` §5), and the harness link
`https://github.com/thisisforlearn/kproof`.

## Email construction

- Headers: To/Cc as above;
  `Subject: [PATCH] lib/reed_solomon: reject non-coprime prim in init_rs_gfp`
  (patch subject verbatim after the `[PATCH]` prefix, matching the
  intel-qep/plx-dma precedents).
- Body: patch body lines verbatim (from `codec_init() computes...`
  through `...gcd(11, 255) == 1.`), then the Testing block, then
  `Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>`
  verbatim from the patch.
- Trailer: `---`, diffstat
  ` lib/reed_solomon/reed_solomon.c |    7 +++++++` /
  ` 1 file changed, 7 insertions(+)` (exact, per
  `findings5/fix-rslib-patch.md` §5), blank line, then the diff
  section copied programmatically from the patch file.

## Verification (run, independent check script)

- Patch body appears as a contiguous verbatim block in the email: yes.
- Patch subject is contained verbatim in the email Subject line: yes.
- Diff section (from `diff --git` to EOF) byte-identical to the
  patch file's diff section: yes (`diff lines equal: True`;
  generator reported `diff identical: True`).
- Line lengths: max pre-diff line 73 chars; no pre-diff line >75.
  Whole-file >75 lines are only line 62 `diff --git ...` (78) and
  line 74 `@@ ...` hunk header (88) — diff headers, excepted.
- No CR bytes; LF only.
- Required strings present: run id `49250068936`, baseline
  `not ok 2 rslib_prim_hang_rejected` / `pass:1 fail:1`,
  `EXPECTATION FAILED`, `Expected worker->rs == ((void *)0)`,
  pointer `ff3eba1bc129f1c0`, patched `ok 1`/`ok 2`/`pass:2 fail:0`/
  `ok 1 rslib_prim`, checkpatch/apply-clean statement, harness URL,
  Signed-off-by, `akpm@linux-foundation.org`, `linux-kernel@vger.kernel.org`.
- `forever` / `hangs forever` absent from the email.

No other files modified; no commit/push/build/run performed.
Scratch under `artifacts\tmp-rsemail\` removed after verification.
