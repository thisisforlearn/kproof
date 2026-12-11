# GFS2 `lf_depth` patch — assembly and validation (2026-12-11)

Created: `patches/gfs2-lfdepth-fix.patch` (only patch file created by this task).
Kernel tree `D:\bugs-in-linux\linux` was read-only throughout; the edit was made on an
edited copy under `D:\bugs-in-linux\artifacts\tmp-gfs2\` and assembled with
`git diff --no-index`. No kernel files were modified (`git -C linux status --porcelain -- fs/gfs2/dir.c`
is empty at the end).

**Verdict up front: NOT DROPPED.** The lore report is a bug report only, with no follow-ups
and no fix patch (§2). The single-hunk `get_leaf()` validation covers all three `BIT()`
consumers including split (§1), so no extra guard was added.

---

## 1. Re-verification in current code (Task 1)

Tree: `linux/Makefile` 7.4-rc6 (per `findings3/gfs2-fix.md`); `fs/gfs2/dir.c` SHA256
(original) `90C9A4957CC53E1F4A6848BA144B0485C0855FF85EF8CFBA17C78ECB814A4EA6`.

### 1.1 `get_leaf()` has `dip`, and the fix needs no plumbing

```c
static int get_leaf(struct gfs2_inode *dip, u64 leaf_no,   /* fs/gfs2/dir.c:765 */
		    struct buffer_head **bhp)
{
	struct inode *inode = &dip->i_inode;
	struct gfs2_glock *gl = gfs2_inode_glock(inode);
	struct gfs2_sbd *sdp = GFS2_SB(inode);
	int error;

	error = gfs2_meta_read(gl, leaf_no, DIO_WAIT, 0, bhp);
	if (!error && gfs2_metatype_check(sdp, *bhp, GFS2_METATYPE_LF)) {
		error = -EIO;
	}
	return error;
}
```

`dip->i_depth` is `u8` (`fs/gfs2/incore.h:407`) and already range-validated at load.

### 1.2 Precedents for `gfs2_consist_inode()` + `-EIO`

- `fs/gfs2/glops.c:453-463` — `di_depth > GFS2_DIR_MAX_DEPTH`, and exhash
  `depth < ilog2(sd_hash_ptrs)`: both `gfs2_consist_inode(ip); return -EIO;`
  (the direct analogue).
- `fs/gfs2/dir.c:1052-1058` (`dir_split_leaf()`, `!half_len` guard):
  `fs_warn(...); gfs2_consist_inode(dip); error = -EIO;` at lines 1053-1056 —
  an existing depth-inconsistency check in a leaf consumer already chose consist.
- Also consistent with `findings3/gfs2-fix.md` §2.3 (`dir.c:353-357`, `833-835`,
  `1445-1453`, `2151-2153`).

### 1.3 All three `BIT()` consumers pass through `get_leaf()` — split traced

| Consumer | `BIT()` site | Leaf fetch | Covered? |
|---|---|---|---|
| `dir_e_read()` (readdir) | `dir.c:1569` `len = BIT(dip->i_depth - depth);` | `gfs2_dir_read_leaf()` → `get_leaf(ip, lfn, &bh)` at `dir.c:1396` (and second pass `1432`); `*depth = lf->lf_depth` at `1401` only after `get_leaf()` succeeds | Yes — `-EIO` propagates (`goto out`, loop breaks at `1566-1567`) before the shift |
| `gfs2_dir_exhash_dealloc()` | `dir.c:2137` `len = BIT(dip->i_depth - be16_to_cpu(leaf->lf_depth));` | `get_leaf(dip, leaf_no, &bh)` at `dir.c:2133`, `goto out` on error at `2134-2135` | Yes — fails before the shift; no non-progressing/double-free loop |
| `dir_split_leaf()` | `dir.c:1050` `len = BIT(dip->i_depth - be16_to_cpu(oleaf->lf_depth));` | **`get_leaf(dip, leaf_no, &obh)` at `dir.c:1030`** (after `get_leaf_nr()` at `1025`), returns error at `1031-1032` | Yes — split has **no own leaf-fetch path**; the central check fires before `gfs2_trans_add_meta()`/`new_leaf()` at `1040-1042` |

Split-path `!half_len` guard analysis (`dir.c:1050-1058`), re-confirmed: the equality
test at `1035` (`i_depth == lf_depth`) lets `lf_depth > i_depth` slip through; `new_leaf(..., lf_depth + 1)`
at `1042` allocates a real block; the `BIT()` at `1050` executes the UB shift; only then does
`half_len == 0` (`1052`) catch the `lf_depth == i_depth + 1` case (x86 masked shift truncates
`len` to 0). For a larger delta (e.g. `+42`) the masked count gives a wrong non-zero `len`,
`half_len != 0`, and the guard is bypassed. The central `> i_depth` check in `get_leaf()`
rejects all of these before allocation. **No additional split guard is needed**; the existing
`!half_len` guard is left untouched (still reachable only for the `lf_depth == i_depth` case
that cannot pass `1035` — defence in depth, not removed).

Grep-complete `lf_depth`/`get_leaf(` over `fs/gfs2` (20 hits, all `dir.c`): every reader goes
through `get_leaf()` (call sites `813`, `853`, `1030`, `1396`, `1432`, `1756`, `2021`, `2059`,
`2133`); remaining `lf_depth` hits are writers (`896` `new_leaf`, `1129` split write-back,
`1763` chained inherit) operating on buffers `get_leaf()` already vetted. Chained leaves inherit
the head leaf's depth (`1763`), so a per-block check never rejects a legitimate chain.

Buffer-head ownership: the new branch mirrors the existing metatype branch exactly (set
`-EIO`, return without `brelse()`); every caller treats an error return as "no buffer
transferred" (e.g. `dir.c:1031-1032`, `1397-1398`, `2134-2135`). Auditing the pre-existing
metatype-branch ref leak is out of scope for this patch.

Safety: kernel-written leaves always satisfy `lf_depth <= i_depth` — `dir_make_exhash()`
creates depth 0 (`dir.c:938`), split increments only up to `i_depth` and returns 1
("can't split") when equal (`1035-1038`), chained leaves inherit (`1763`). The check is
`>` (not `>=`): `lf_depth == i_depth` is legitimate and drives `dir_double_exhash()`.

---

## 2. Duplicate / reporter check via lore (Task 2) — NOT DROPPED

`webfetch` of `lore.kernel.org` still returns the Anubis anti-bot page, but the real-browser
(`browse`) path loads lore normally. Fetched 2026-12-11:

- Search: `https://lore.kernel.org/all/?q=lf_depth` — first (top-relevance) hit is the
  bug report; remaining hits are old unrelated patches mentioning `lf_depth` incidentally
  (e.g. `[PATCH 4/6] gfs2: Introduce gfs2_inode_glock`, libgfs2 namespace series). No
  `validate lf_depth` / fix patch in the 135 results.
- `https://lore.kernel.org/gfs2/?q=lf_depth` — same: the bug report is the only relevant
  recent item.
- Bug report permalink:
  <https://lore.kernel.org/all/tencent_B367A2067C2EA3845289BED747449C264D09@qq.com/>
  - Message-ID: `<tencent_B367A2067C2EA3845289BED747449C264D09@qq.com>`
  - Raw `From:` header (exact, from `/raw`): `Guikun Yang <yangguikun19@qq.com>`
  - Date: `Tue, 03 Nov 2026 10:00:00 +0800`; To: Andreas Gruenbacher; Cc:
    `gfs2@lists.linux.dev`, `linux-kernel@vger.kernel.org`
  - Subject: `[Bug report] gfs2: unvalidated lf_depth causes shift-out-of-bounds in dir_e_read, dir_split_leaf and gfs2_dir_exhash_dealloc`
  - Thread overview: **[no followups]** / "only message in thread" — no reply, no fix patch
    in the thread, and no separate fix found in the lore searches above.
  - The report itself proposes the same central check ("All three sites obtain their buffer
    through get_leaf() … one check there covers them", with a `gfs2_consist_inode(dip)` +
    `-EIO` snippet) — independent corroboration of the §1 fix shape.

**Conclusion: do not DROP** (no fix patch exists in any state found). Only a bug report
exists, so the patch carries:

```
Reported-by: Guikun Yang <yangguikun19@qq.com>
Link: https://lore.kernel.org/all/tencent_B367A2067C2EA3845289BED747449C264D09@qq.com/
```

(The `Link:` trailer was added because checkpatch warned that `Reported-by:` should be
immediately followed by a `Closes:`/`Link:` URL; after adding it checkpatch is fully clean, §4.)

---

## 3. Fix assembly (Task 3)

Method: original `fs/gfs2/dir.c` copied to `artifacts/tmp-gfs2/a/` and `…/b/`; the `b/` copy
edited with the single hunk below; `git diff --no-index -- a/fs/gfs2/dir.c b/fs/gfs2/dir.c`
run in the scratch dir, headers rewritten to `a/fs/gfs2/dir.c` / `b/fs/gfs2/dir.c`, and wrapped
in format-patch (mbox `From`, `From: Vaibhav Agarwal <contectforbusiness@proton.me>`,
`Date: Fri, 11 Dec 2026 12:00:00 +0000`, `Subject: [PATCH] gfs2: validate lf_depth against inode depth in get_leaf()`).

```diff
@@ -768,12 +768,19 @@ static int get_leaf(struct gfs2_inode *dip, u64 leaf_no,
 	struct gfs2_sbd *sdp = GFS2_SB(inode);
+	struct gfs2_leaf *leaf;
 	int error;
 
 	error = gfs2_meta_read(gl, leaf_no, DIO_WAIT, 0, bhp);
 	if (!error && gfs2_metatype_check(sdp, *bhp, GFS2_METATYPE_LF)) {
 		/* pr_info("block num=%llu\n", leaf_no); */
 		error = -EIO;
+	} else if (!error) {
+		leaf = (struct gfs2_leaf *)(*bhp)->b_data;
+		if (be16_to_cpu(leaf->lf_depth) > dip->i_depth) {
+			gfs2_consist_inode(dip);
+			error = -EIO;
+		}
 	}
 
 	return error;
```

Commit body covers: problem (unchecked `lf_depth` vs validated `i_depth`;
`BIT(i_depth - lf_depth)` underflows to a huge/UB shift, `len` truncates to 0, infinite
loop in readdir and non-progressing dealloc, split UB + wasted allocation + guard bypass,
crafted/corrupted leaf); fix (central validation in `get_leaf()`, which already has `dip`,
following the `glops.c:453-463` / `dir.c:1053-1056` precedents, covering readdir/dealloc/split);
safety (legitimate images always `lf_depth <= i_depth` by construction, `==` still allowed);
`Reported-by: Guikun Yang <yangguikun19@qq.com>` + `Link:` + `Signed-off-by:`. No `Fixes:`
tag — the body states no introducing commit is proven (omitted deliberately; see
`findings3/gfs2-fix.md`).

Exact diffstat (`git apply --stat`, cwd `linux/`):

```
 fs/gfs2/dir.c |    7 +++++++
 1 file changed, 7 insertions(+)
```

`git apply --numstat`: `7	0	fs/gfs2/dir.c`.

---

## 4. Validation (Task 4)

All run 2026-12-11 in `D:\bugs-in-linux\linux` unless stated.

### 4.1 `git apply --check` — exit 0

```
$ git apply --check ..\patches\gfs2-lfdepth-fix.patch
apply_check_exit=0
```

Scratch apply test: patch applied to a fresh scratch copy (`artifacts/tmp-gfs2/test2/`, a
scratch `git init` tree containing the original `dir.c`) succeeds and the resulting file
SHA256 `98CED4D3F6FC6217BCCCED0BBB34D343546ECF5658A6FEEC71398A8B4B05C323` matches the edited
`b/` copy exactly.

### 4.2 `checkpatch --strict` — ZERO errors/warnings (MSYS2 perl, cwd `linux/`)

```
$ & D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict ..\patches\gfs2-lfdepth-fix.patch
Use of uninitialized value $maintained_status{"fs/gfs2/dir.c"} in pattern match (m//) at scripts/checkpatch.pl line 1183.
Use of uninitialized value $maintained_status{"fs/gfs2/dir.c"} in pattern match (m//) at scripts/checkpatch.pl line 1183.
total: 0 errors, 0 warnings, 0 checks, 19 lines checked

..\patches\gfs2-lfdepth-fix.patch has no obvious style problems and is ready for submission.
checkpatch_exit=0
```

(The two `Use of uninitialized value … checkpatch.pl:1183` lines are perl runtime noise from
the MSYS2 perl + this tree's `MAINTAINERS` parsing; they are not checkpatch findings — the
authoritative total line is `0 errors, 0 warnings`. Before the `Link:` trailer was added the
same command reported `total: 0 errors, 1 warnings, 0 checks` (the `Reported-by:`/URL warning);
adding `Link:` cleared it.)

### 4.3 `git send-email --dry-run` — exit 0

```
$ git -c user.name="Vaibhav Agarwal" -c user.email="contectforbusiness@proton.me" send-email --dry-run ..\patches\gfs2-lfdepth-fix.patch
..\patches\gfs2-lfdepth-fix.patch
(mbox) Adding cc: Vaibhav Agarwal <contectforbusiness@proton.me> from line 'From: Vaibhav Agarwal <contectforbusiness@proton.me>'
(body) Adding cc: Guikun Yang <yangguikun19@qq.com> from line 'Reported-by: Guikun Yang <yangguikun19@qq.com>'
(body) Adding cc: Vaibhav Agarwal <contectforbusiness@proton.me> from line 'Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>'
Dry-OK. Log says:
...
Subject: [PATCH] gfs2: validate lf_depth against inode depth in get_leaf()
...
Result: OK
send_email_exit=0
```

### 4.4 LF / whitespace scan

- Patch file: 2921 bytes, `CR_count=0`, `LF_count=69`, ends with LF.
- Trailing whitespace: **none on added/body lines**. The only lines a naive scan flags are
  patch lines 56 and 68 — single-space unified-diff context lines representing blank source
  lines (standard diff format, not trailing whitespace in the source). `git diff --check`
  on the `a/`→`b/` change reports no whitespace errors.
- Added code lines use tabs (`+`-lines 54, 61-66).
- Lines >75 chars: line 40 `Link:` URI (86, exempt — checkpatch clean) and line 50 hunk
  header (78, the standard `@@ … get_leaf(struct gfs2_inode *dip, …` context line).

### 4.5 Tree cleanliness

```
$ git -C D:\bugs-in-linux\linux status --porcelain -- fs/gfs2/dir.c
(empty)  # kernel unmodified
$ git -C D:\bugs-in-linux status --porcelain -- patches
?? patches/gfs2-lfdepth-fix.patch   # the single new file from this task
                                  # (other ?? patches/ entries are other tasks')
```

---

## 5. Files created

- `patches/gfs2-lfdepth-fix.patch` — the patch (single hunk, `fs/gfs2/dir.c`, +7/−0).
- `findings3/fix-gfs2-patch.md` — this report.
- Scratch only: `artifacts/tmp-gfs2/` (`a/`, `b/`, `test2/` copies, `assemble.py`).

Nothing else was created or modified; no build/run/commit/push performed, nothing written
outside the permitted roots.
