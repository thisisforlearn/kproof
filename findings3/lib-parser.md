# Verification: lib/parser.c `match_number()` trailing-junk — findings3/lib-parser.md

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux` (read-only; shallow, 1 commit — no local blame/history). Prior candidate: `findings2/lib-kunit.md` §1 (self-score 8/10). This file is the only write.

**Verdict up front: CONFIRMED, score 8/10 retained (arguably 8.5).** The leniency is an oversight, not documented intent; the inconsistency with the kstrto-backed siblings in the same file is exact; and a full caller scan shows the fix is a strict no-op for 71 of 72 in-tree call sites. The one remaining unknown is a lore in-flight patch (lore/patchwork are Anubis-blocked from this environment — see §1.3), which must be re-checked before posting.

---

## 1. Duplicate / intent check (decisive)

### 1.1 The defect, verbatim (local tree = upstream master)

`lib/parser.c:138-156`:

```c
static int match_number(substring_t *s, int *result, int base)
{
	char *endp;
	char buf[NUMBER_BUF_LEN];
	int ret;
	long val;

	if (match_strlcpy(buf, s, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN)
		return -ERANGE;
	ret = 0;
	val = simple_strtol(buf, &endp, base);
	if (endp == buf)
		ret = -EINVAL;
	else if (val < (long)INT_MIN || val > (long)INT_MAX)
		ret = -ERANGE;
	else
		*result = (int) val;
	return ret;
}
```

`*endp` is never checked for `'\0'`. `match_int()` (`lib/parser.c:194-197`, base 0), `match_octal()` (`:249-252`, base 8) and `match_hex()` (`:265-268`, base 16) all funnel through it.

I fetched `torvalds/linux/master:lib/parser.c` from raw.githubusercontent.com today: `match_number()` is **byte-identical** to the local copy — no landed fix upstream.

### 1.2 Sibling inconsistency — confirmed precisely

Same file, same doc-comment shape ("Attempts to parse the substring_t as a … integer. Returns -EINVAL or -ERANGE on failure"), different backends:

- `match_u64int()` — `lib/parser.c:170-182`:
  ```c
  ret = kstrtoull(buf, base, &val);   /* lib/parser.c:178 */
  ```
- `match_uint()` — `lib/parser.c:210-218`:
  ```c
  return kstrtouint(buf, 10, result); /* lib/parser.c:217 */
  ```

`kstrtoull`/`kstrtouint` reject trailing junk by construction: `_kstrtoull()` (`lib/kstrtox.c:99-117`) advances past the digits, tolerates one trailing `'\n'`, then `if (*s) return -EINVAL;` (`lib/kstrtox.c:113-114`). So today, in one file:

- `match_uint("12abc")` → **-EINVAL**; `match_int("12abc")` → **0, result 12**.
- `match_u64("12abc")` → **-EINVAL**; `match_hex("ffz")` → **0, result 255**.

Nothing in `include/linux/parser.h` (40 lines, no semantic docs) or in the doc comments at `lib/parser.c:126-137,184-193,239-248,255-264` documents prefix-parse tolerance. The docs promise whole-substring parsing ("parse the substring **as** a number", "-EINVAL on failure") identically for the strict siblings. **Conclusion: oversight, not intent.** (Two genuine differences to also note honestly: `match_int` auto-detects base via base 0 while `match_uint` is decimal-only — that part is intentional per their names/docs and the fix preserves it.)

### 1.3 Duplicate-patch check — attempted, environment-blocked (honest caveat)

- `lore.kernel.org` search fetch → Anubis bot-check page ("Making sure you're not a bot!"), no content.
- Patchwork API (`patchwork.kernel.org/api/patches/?search=match_int+parser`) → same Anubis block.
- Web search → HTTP 402 (same as in findings2).

Substitute evidence: upstream master still carries the defect verbatim (§1.1), so no *landed* fix exists. An *in-flight* patch cannot be excluded from here — **re-run a lore search for `match_int`/`match_number` trailing patches before posting.** (Local clone is shallow so `git log`/blame-style history is unavailable; the "simple_strtol + only `endp == buf` checked" shape is consistent with a pre-kstrto-era helper that was never migrated when its siblings were.)

### 1.4 Bonus edges found while tracing (both argue for the kstrtoint fix over a 1-line `*endp` patch)

Hand-traced through `simple_strtol` → `simple_strtoul` → `simple_strntoull` (`lib/vsprintf.c:81-103,128-149`, same `_parse_integer_fixup_radix` as kstrto):

| Input (API) | Today | Why | 1-line `*endp` fix | kstrtoint fix |
|---|---|---|---|---|
| `"12abc"` (int) | 0 / 12 | stops at `'a'` | -EINVAL ✓ | -EINVAL ✓ |
| `"-"` (int/hex) | **0 / 0** | `simple_strtol` strips `-`, endp lands on `'\0'`, val 0, `endp != buf` | still 0 / 0 ✗ | -EINVAL ✓ |
| `"0x"` (hex, base16) | **0 / 0** | fixup strips `0x`, zero digits consumed, endp at `'\0'` ≠ buf | still 0 / 0 ✗ | -EINVAL ✓ |
| `"08"`/`"09"` (octal) | **0 / 0** | parses `'0'`, stops at `8`/`9` | -EINVAL ✓ | -EINVAL ✓ |
| `" 12"` (int) | -EINVAL | no whitespace skip in either backend | -EINVAL (unchanged) | -EINVAL (unchanged) |
| `"12\n"` (int) | 0 / 12 | leniency | **-EINVAL (regression vs siblings)** | 0 / 12 ✓ (kstrto trailing-newline rule, `lib/kstrtox.c:111-112`) |
| `"+12"` (int) | -EINVAL | `'+'` not handled by simple_strtol | -EINVAL (unchanged) | **0 / 12 ( widening )** |

So the minimal `*endp` patch fixes the headline bug but leaves `"-"`→0 and hex `"0x"`→0, and breaks trailing-newline parity with `match_uint`/`match_u64`. The kstrtoint rewrite (§3) fixes all strictness holes, keeps newline parity, at the cost of one benign widening (`"+12"` now accepted — which is exactly what the kstrto siblings already do, `lib/kstrtox.c:137-138,248-250`).

---

## 2. Caller impact scan

Method: `rg "match_int\(|match_hex\(|match_octal\("` over the whole tree → 78 lines = 3 definitions + 3 declarations + **72 call sites** (67× `match_int`, 5× `match_hex`, **0× `match_octal`**). For every caller file I extracted its `match_table_t` patterns and checked whether the captured substring is a pure number **by construction** or the raw token tail.

### 2.1 The gating mechanism (why most callers are unaffected)

`match_one()` (`lib/parser.c:78-96`) handles numeric pattern verbs (`%d/%u/%o/%x`) by running `simple_strto*(s, &args[argc].to, base)` itself, then setting `s = args[argc].to` and looping; when the pattern is exhausted it requires `strcmp(p, s) == 0`. Consequence: for a pattern like `"queue_size=%d"`, input `"queue_size=12abc"` makes `args.to` stop at `'a'`, the final `strcmp("", "abc")` fails, **the token does not match at all**, and `match_int()` is never called with the junk substring. The substring handed to `match_int` in this class contains digits (and sign/`0x` prefix) only — it cannot contain trailing junk. The fix is a no-op for these callers on both valid and invalid input.

### 2.2 Per-file classification

**Class A — numeric pattern (`%d`/`%u`/`%x`): suffix never reaches `match_*`. Verdict: SAFE (strict no-op).**

| File | Pattern(s) | Sites |
|---|---|---|
| `kernel/cgroup/rdma.c:31-34` | `hca_handle=%d`, `hca_object=%d` | 2× int (`:564,576`, both check ret) |
| `mm/vmscan.c:8111` | `swappiness=%d` | 1× int (`:8143`, checks ret) |
| `fs/f2fs/super.c:377-378` | `disable:%u`, `disable:%u%%` | 2× int (`:1073,1082`) — see note below |
| `fs/gfs2/ops_fstype.c:941` + `lock_dlm.c:1443` | `jid=%d`, `first=%d` | 2× int (`:996,1007`, check ret) |
| `drivers/block/zloop.c:43` | `id=%d` | 1× int (`:1533`) |
| `drivers/block/rnbd/rnbd-clt-sysfs.c:50,53` | `dest_port=%d`, `nr_poll_queues=%d` | 2× int (`:154,189`) |
| `drivers/scsi/scsi_debug.c:1182` | `reftag_adjust=%d` | 1× int (`:1220`, `error =` consumed) |
| `drivers/infiniband/ulp/srp/ib_srp.c:3315,3320` + `%d/%u` table `:3317-3331` | `pkey=%x`, `io_class=%x`, rest `%d/%u` | 18× int + 2× hex, all check ret |
| `drivers/target/target_core_user.c:2445-2450` | `%d` table | 10× int, all check ret |
| `drivers/target/target_core_pscsi.c:704-707` | `%d` table | 4× int, check ret |
| `drivers/target/target_core_file.c:698-699` | `fd_buffered_io=%d`, `fd_async_io=%d` | 2× int, check ret |
| `drivers/target/target_core_configfs.c:2128-2136` | `res_holder=%d`, `res_type=%x`, `res_scope=%x`, … | 4× int + 2× hex, check ret |
| `drivers/nvme/target/fcloop.c:39-40` | `roles=%d`, `fcaddr=%x` | 1× int + 1× hex |
| `drivers/nvme/host/fabrics.c:682-702` | `%d` table | 11× int, check ret |

Notes:
- **f2fs `disable:%u%%`** (`fs/f2fs/super.c:378`): the `%` suffix the task worried about is consumed by the *pattern* (`%%` literal match, `lib/parser.c:56-60`); `args.to` excludes it, so the substring reaching `match_int` is digits-only. `"disable:12%"` keeps working; `"disable:12%x"` already fails token matching today. SAFE — this is the tokenization-first case, confirmed.
- **`target_core_rd.c:563,570,578` ignores the `match_int` return value** and uses a potentially stale `arg`. Pre-existing wart — but via its `%d` patterns (`:536-538`) a junk suffix already fails token matching before `match_int` is reached, so the fix changes nothing there. Flagged as adjacent, not introduced.

**Class B — `%s` pattern: raw token tail reaches `match_int`. Exactly 1 site.**

- `fs/nfs/nfs4idmap.c:388-391` patterns `"uid:%s"`, `"gid:%s"`, `"user:%s"`, `"group:%s"`; `:522` `match_int(&substr, &im->im_id)` for `Opt_find_user/group` (the uid/gid-name branches use string lookup instead). Here trailing junk *does* reach `match_int`: `"user:1001abc"` parses as 1001 today. Post-fix: `-EINVAL` → `goto out` (fail-closed). No legitimate suffix exists for a numeric uid/gid. **Verdict: SAFE, intended behavior change only for malformed input.**

**`match_octal`: zero in-tree callers** (definition `lib/parser.c:249` + declaration `include/linux/parser.h:34` only). In-tree risk: none. (It is `EXPORT_SYMBOL`'d, so hypothetical out-of-tree modules could exist — same argument as Class B.)

### 2.3 The "size=10M" unit-suffix question — answered: no caller relies on it

No `match_int`/`match_hex` caller parses unit-suffixed sizes. The size options that go through `%s` captures use **already-strict** sibling APIs, proving pure-number expectation in-tree:

- TCMU `dev_size=%s` → `match_u64` (`drivers/target/target_core_user.c:2444,2619`) — kstrtoull-backed, already rejects `"10M"`.
- FILEIO `fd_dev_size=%s` → direct `kstrtoull(arg_p, 0, …)` (`drivers/target/target_core_file.c:733-739`) — already rejects suffixes.
- `memparse()` (the unit-suffix API) appears in **none** of the match_int caller files checked (f2fs, zloop, nfs4idmap, target_core_{file,rd,user}).

**Overall risk: low.** 71/72 sites are unreachable-with-junk by construction; 1 site changes only malformed-input behavior (fail-closed); `match_octal` has no callers. The only user-visible change is that previously-silently-accepted typos in mount/config options (e.g. `user:1001abc`, or a future `%s`-pattern caller) now get `-EINVAL` instead of a truncated parse — which is the point of the fix.

---

## 3. Fix + KUnit test

### 3.1 Exact fix — mirror the sibling pattern (`match_u64int`, `lib/parser.c:170-182`)

Replace `match_number()`'s body (keep signature, `NUMBER_BUF_LEN` guard, and all three callers unchanged):

```c
static int match_number(substring_t *s, int *result, int base)
{
	char buf[NUMBER_BUF_LEN];

	if (match_strlcpy(buf, s, NUMBER_BUF_LEN) >= NUMBER_BUF_LEN)
		return -ERANGE;

	return kstrtoint(buf, base, result);
}
```

Why `kstrtoint` and not the 1-line `*endp` check: §1.4 — it also closes the `"-"`→0 and hex `"0x"`→0 holes, preserves trailing-`'\n'` parity with `match_uint`/`match_u64`, and deletes the `endp`/`long` plumbing. Semantics preserved: base-0 auto-detection (`0x` hex, leading-`0` octal) goes through the same `_parse_integer_fixup_radix` (`lib/kstrtox.c:27-41`); base 16 still accepts a `0x` prefix and negative values (`kstrtoll` `'-'` path, `lib/kstrtox.c:164-170`); range errors still `-ERANGE` (`kstrtoint`, `lib/kstrtox.c:270-271`); over-long substrings still `-ERANGE` via the unchanged guard. Declared deltas to call out in the commit message: `"-"`/`"0x"` now `-EINVAL` (were accidental 0); `"+12"` now accepted (sibling parity — drop this case / use the 1-line fix instead if a maintainer objects); `"12\n"` stays accepted.

Fallback if reviewers prefer minimalism: add `else if (*endp) ret = -EINVAL;` after `lib/parser.c:149-150`. Acceptable, but strictly weaker (§1.4).

### 3.2 KUnit suite — new file `lib/tests/parser_kunit.c` (none exists in tree)

Wiring (mirroring `CMDLINE_KUNIT_TEST`): `lib/Kconfig.debug` after line 2980:

```
config PARSER_KUNIT_TEST
	tristate "KUnit test for parser API" if !KUNIT_ALL_TESTS
	depends on KUNIT
	default KUNIT_ALL_TESTS
	help
	  This builds the parser API unit test.
```

and `lib/tests/Makefile` near line 15: `obj-$(CONFIG_PARSER_KUNIT_TEST) += parser_kunit.o`. No `lib/Makefile` change needed (`parser.o` is unconditional, `lib/Makefile:55`).

Test code (result-untouched asserts matter: both old and new implementations only write `*result` on success — `lib/parser.c:153-154` / `lib/kstrtox.c:272`):

```c
// SPDX-License-Identifier: GPL-2.0
#include <kunit/test.h>
#include <linux/errno.h>
#include <linux/limits.h>
#include <linux/parser.h>
#include <linux/string.h>

static substring_t parser_sub(char *s)
{
	return (substring_t){ .from = s, .to = s + strlen(s) };
}

/* The headline bug: trailing junk must be -EINVAL, result untouched. */
static void parser_match_int_trailing_junk(struct kunit *test)
{
	char s1[] = "12abc", s2[] = "0x10z";
	int res = 999;
	substring_t sub;

	sub = parser_sub(s1);
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -EINVAL);
	KUNIT_EXPECT_EQ(test, res, 999);

	sub = parser_sub(s2);
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -EINVAL);
	KUNIT_EXPECT_EQ(test, res, 999);
}

static void parser_match_int_valid(struct kunit *test)
{
	char s1[] = "12", s2[] = "-5", s3[] = "0x10", s4[] = "010", s5[] = "12\n";
	int res = 999;
	substring_t sub;

	sub = parser_sub(s1);
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 12);

	sub = parser_sub(s2);
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, -5);

	sub = parser_sub(s3);	/* base 0: hex auto-detect preserved */
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 16);

	sub = parser_sub(s4);	/* base 0: octal auto-detect preserved */
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 8);

	sub = parser_sub(s5);	/* trailing '\n': parity with match_uint/match_u64 */
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 12);
}

static void parser_match_int_edges(struct kunit *test)
{
	char s1[] = " 12", s2[] = "", s3[] = "-", s4[] = "+12";
	int res = 999;
	substring_t sub;

	sub = parser_sub(s1);	/* leading space: -EINVAL before and after */
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -EINVAL);

	sub = parser_sub(s2);
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -EINVAL);

	sub = parser_sub(s3);	/* lone '-': baseline wrongly returns 0/0 */
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -EINVAL);
	KUNIT_EXPECT_EQ(test, res, 999);

	sub = parser_sub(s4);	/* '+': accepted post-fix (kstrto parity) */
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 12);
}

static void parser_match_hex_trailing_junk(struct kunit *test)
{
	char s1[] = "ffz", s2[] = "0x12g", s3[] = "0x", s4[] = "ff", s5[] = "0xff";
	int res = 999;
	substring_t sub;

	sub = parser_sub(s1);
	KUNIT_EXPECT_EQ(test, match_hex(&sub, &res), -EINVAL);
	KUNIT_EXPECT_EQ(test, res, 999);

	sub = parser_sub(s2);
	KUNIT_EXPECT_EQ(test, match_hex(&sub, &res), -EINVAL);

	sub = parser_sub(s3);	/* bare prefix: baseline wrongly returns 0/0 */
	KUNIT_EXPECT_EQ(test, match_hex(&sub, &res), -EINVAL);

	sub = parser_sub(s4);
	KUNIT_EXPECT_EQ(test, match_hex(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 255);

	sub = parser_sub(s5);
	KUNIT_EXPECT_EQ(test, match_hex(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 255);
}

static void parser_match_octal_edges(struct kunit *test)
{
	char s1[] = "07x", s2[] = "08", s3[] = "09", s4[] = "077", s5[] = "8";
	int res = 999;
	substring_t sub;

	sub = parser_sub(s1);
	KUNIT_EXPECT_EQ(test, match_octal(&sub, &res), -EINVAL);
	KUNIT_EXPECT_EQ(test, res, 999);

	sub = parser_sub(s2);	/* baseline wrongly returns 0/0 */
	KUNIT_EXPECT_EQ(test, match_octal(&sub, &res), -EINVAL);

	sub = parser_sub(s3);
	KUNIT_EXPECT_EQ(test, match_octal(&sub, &res), -EINVAL);

	sub = parser_sub(s4);
	KUNIT_EXPECT_EQ(test, match_octal(&sub, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 63);

	sub = parser_sub(s5);	/* control: -EINVAL before and after */
	KUNIT_EXPECT_EQ(test, match_octal(&sub, &res), -EINVAL);
}

static void parser_match_range(struct kunit *test)
{
	char s1[] = "2147483648", s2[] = "-2147483649";
	int res = 999;
	substring_t sub;

	sub = parser_sub(s1);	/* -ERANGE before and after (regression guard) */
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -ERANGE);
	KUNIT_EXPECT_EQ(test, res, 999);

	sub = parser_sub(s2);
	KUNIT_EXPECT_EQ(test, match_int(&sub, &res), -ERANGE);
}

static struct kunit_case parser_test_cases[] = {
	KUNIT_CASE(parser_match_int_trailing_junk),
	KUNIT_CASE(parser_match_int_valid),
	KUNIT_CASE(parser_match_int_edges),
	KUNIT_CASE(parser_match_hex_trailing_junk),
	KUNIT_CASE(parser_match_octal_edges),
	KUNIT_CASE(parser_match_range),
	{}
};

static struct kunit_suite parser_test_suite = {
	.name = "parser",
	.test_cases = parser_test_cases,
};

kunit_test_suite(parser_test_suite);
MODULE_LICENSE("GPL");
```

Baseline expectations (hand-traced, §1.4): `parser_match_int_trailing_junk`, `parser_match_hex_trailing_junk`, `parser_match_octal_edges` **FAIL** on unpatched code (return 0 where -EINVAL expected); `parser_match_int_edges` fails on the `"-"` sub-case (and `"+12"` if the minimal-fix fallback were chosen); `parser_match_int_valid` and `parser_match_range` pass both before and after (controls).

---

## 4. CI via KUnit in QEMU

Goal check: with **test-only patch on baseline**, the `parser` suite must report `not ok`; with the **full fix**, `ok`. Build the test **built-in** (`=y`, not `=m`) so it runs at boot with no module loading in the harness.

Config fragment:

```
CONFIG_KUNIT=y
CONFIG_PARSER_KUNIT_TEST=y
```

Recipe sketch (x86_64):

```sh
make defconfig
scripts/config -e KUNIT -e PARSER_KUNIT_TEST
make olddefconfig
make -j$(nproc) bzImage
qemu-system-x86_64 -m 1024 -nographic -no-reboot \
  -kernel arch/x86_64/boot/bzImage \
  -append "console=ttyS0 panic=-1" \
  -drive file=rootfs.ext4,format=raw,if=virtio &> boot.log &
# (or kunit.py: tools/testing/kunit/kunit.py run --arch=x86_64 'parser*')
grep -E "^(ok|not ok) [0-9]+ parser" boot.log          # suite verdict
grep -E "parser_match" boot.log                          # per-case KTAP lines
```

Checker markers:

- **Baseline + test-only patch → must FAIL:** suite line `not ok N parser`, with failing subtests `parser_match_int_trailing_junk`, `parser_match_hex_trailing_junk`, `parser_match_octal_edges` (and the `"-"` assert inside `parser_match_int_edges`); controls `parser_match_int_valid`, `parser_match_range` still `ok` — proving the harness distinguishes bug from noise.
- **Baseline + test + fix → must PASS:** `ok N parser`, all six cases `ok`.
- Guard against false-green: assert the log contains `KTAP version` and the suite name `parser` (i.e. the test actually ran — a missing `CONFIG_PARSER_KUNIT_TEST` would otherwise look like success).

---

## Bottom line

Confirmed oversights-grade inconsistency, zero documented intent, no landed upstream fix (master byte-identical today). Caller risk is **lower** than the original sketch feared: numeric-pattern tokenization already shields 71/72 sites, the single `%s`-fed site (nfs4idmap) fails closed correctly, `match_octal` has no callers, and no in-tree path depends on unit suffixes through `match_int`. Preferred fix is the `kstrtoint` mirror of `match_u64int` (also closes `"-"`/`"0x"`→0 holes; call out the benign `"+12"` widening). Remaining homework before posting: one lore search (blocked here) to exclude an in-flight duplicate. **Score: 8/10 confirmed.**
