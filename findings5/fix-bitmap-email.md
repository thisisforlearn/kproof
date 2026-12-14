# lib bitmap shift fix — email draft evidence (2026-12-14)

Output: `report/lib-bitmap-email.txt` (copy-paste plain text; not sent).
Patch: `patches/lib-bitmap-shift-fix.patch`
(subject `lib/bitmap: avoid wild memset in __bitmap_shift_right for oversized shifts`).
Test harness patch `patches/lib-bitmap-shift-test.patch` was read for context
only and is NOT included in the email; the email states the `bitmap_shift`
KUnit suite is harness-side in the kproof repo, not in this patch (`findings5/
fix-bitmap-patch.md` §§1–5, `findings5/TRIAGE.md` item 1).

## Recipients (kernel tree read-only)

`linux/MAINTAINERS:4784-4807`, section `BITMAP API` (covers `lib/bitmap.c`,
`include/linux/bitmap.h`):

- `M: Yury Norov <yury.norov@gmail.com>` → To:
- `R: Rasmus Villemoes <linux@rasmusvillemoes.dk>` → Cc:
- No `L:` line in this section → Cc: `linux-kernel@vger.kernel.org` (minimum
  per instructions; no other list claimed)

Email headers:

```
To: Yury Norov <yury.norov@gmail.com>
Cc: Rasmus Villemoes <linux@rasmusvillemoes.dk>,
    linux-kernel@vger.kernel.org
Subject: lib/bitmap: avoid wild memset in __bitmap_shift_right for oversized shifts
```

Subject text (74 cols) is identical to the patch `Subject:` (patch file has no
`[PATCH]` prefix, unlike the intel-qep/plx-dma precedents, so none was added).
Signed-off-by verbatim: `Vaibhav Agarwal <contectforbusiness@proton.me>`.

## Run evidence (exact, from serial logs)

Run: https://github.com/thisisforlearn/kproof/actions/runs/49250068936
`gh run view` bitmap legs both green: `bitmap baseline` (job 151517616215,
10m16s) and `bitmap patched` (job 151517616268, 8m44s). (Other legs in the
same run failed, e.g. ehci build; unrelated to bitmap.)

Artifacts downloaded with `TMP`/`TEMP=D:\bugs-in-linux\artifacts\tmp` to
`D:\bugs-in-linux\artifacts\tmp-bmemail\{baseline,patched}\serial.log`
(28528 / 26190 bytes; artifact zips also contained `bzImage`/`initramfs`).

### Baseline signature (patched-out kernel panics mid-KUnit case)

Exact serial lines (baseline `serial.log` lines 367–418, timestamps omitted here):

```
    # Subtest: bitmap_shift
    # module: bitmap_shift_kunit
    1..2
BUG: unable to handle page fault for address: ff79ea5300233e38
#PF: supervisor write access in kernel mode
#PF: error_code(0x0002) - not-present page
Oops: Oops: 0002 [#1] SMP NOPTI
CPU: 0 UID: 0 PID: 69 Comm: kunit_try_catch Tainted: G                 N  7.4.0-rc6-g36727e33dc6a-dirty #1 PREEMPT(lazy) 
RIP: 0010:memset+0xf/0x30
CR2: ff79ea5300233e38 CR3: 0000000017030000 CR4: 0000000000751ef0
 bitmap_shift_right_oversized+0xa5/0x1c0
 kunit_try_run_case+0x90/0x120
CR2: ff79ea5300233e38
RIP: 0010:memset+0xf/0x30
Kernel panic - not syncing: Fatal exception
```

No `ok` line for `bitmap_shift_right_oversized`/`bitmap_shift` is emitted
before the panic — the fault is in the oversized case's wild `memset`
(call trace top frame besides RIP is `bitmap_shift_right_oversized`).

### Patched pass (exact KTAP lines)

Patched `serial.log` lines 367–374:

```
    # Subtest: bitmap_shift
    # module: bitmap_shift_kunit
    1..2
    ok 1 bitmap_shift_right_oversized
    ok 2 bitmap_shift_right_normal
# bitmap_shift: pass:2 fail:0 skip:0 total:2
# Totals: pass:2 fail:0 skip:0 total:2
ok 1 bitmap_shift
```

## Email construction / verification (executed on the produced txt)

- Assembled by splicing `patches/lib-bitmap-shift-fix.patch`: commit body
  (patch lines 6–34) verbatim, then Testing paragraph, then Signed-off-by,
  `---`, diffstat ` lib/bitmap.c | 6 ++++++` / ` 1 file changed, 6 insertions(+)`
  (matches `git apply --stat` recorded in `findings5/fix-bitmap-patch.md` §5),
  blank line, then the patch diff (patch lines 39–55, incl. the trailing
  single-space context line).
- Diff-section byte comparison (script): `diff_match True`, 501 bytes both
  sides; whole patch body substring present in email: `True`; CR count 0 (LF).
- Testing paragraph lines all ≤75 cols (max 66, the run URL line); it cites
  the run URL, `# Subtest: bitmap_shift`, the exact `BUG:` address line,
  `RIP: 0010:memset+0xf/0x30`, `CR2: ff79ea5300233e38`,
  `bitmap_shift_right_oversized`, the panic line, both patched `ok` lines and
  `# bitmap_shift: pass:2 fail:0 skip:0 total:2`, plus `checkpatch --strict:
  0 errors; git apply --check clean.` (both from `fix-bitmap-patch.md` §5:
  checkpatch total `0 errors, 0 warnings, 0 checks, 12 lines checked`,
  `git apply --check` exit 0) and the harness link. No numbers invented.
- Line-length audit of `report/lib-bitmap-email.txt`: the only lines >75 cols
  are (a) line 4, the prescribed Subject header — 83 cols including the
  `Subject: ` prefix, subject text itself 74 cols (same exception noted in
  `fix-bitmap-patch.md` §5); and (b) line 60, the `@@` diff hunk header —
  90 cols, pre-existing context in the patch. Every other line is ≤75 cols.
- No other files modified; kernel tree untouched (read-only MAINTAINERS);
  scratch only under `artifacts\tmp-bmemail\`; nothing committed/sent/built.
