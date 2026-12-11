# 8139too Config1 fix — patch implementer report (kproof, 2026-12-11)

Patch: `patches/8139too-config1-fix.patch`
Kernel tree (READ-ONLY, not modified): `D:\bugs-in-linux\linux` @ `36727e33dc6a7655d52370afb22696a0b418d70c` (`36727e33d myri10ge: fix arm64 build error`)

## Prior finding (location correction)

Task brief cited `findings2/nic-hunt.md` top. That file does not exist under
`findings2/` (only 17 other hunt files there). The identical finding is at the
top of `D:\bugs-in-linux\findings3\nic-hunt.md:9-24` (“F1. 8139too: probe
writes back the *old* Config1 value — PM-enable fixup is a no-op”), evidence
`8139too.c:857-868`, fix one line `RTL_W8 (Config1, new_tmp8);`. Re-verified
against current source below; line numbers and mechanism match HEAD exactly.

Correction to brief wording: the code at :857-868 is in
`rtl8139_init_board()` (`8139too.c:749`), called from `rtl8139_init_one()`
(`:938`), not directly in `rtl8139_init_one()`. Patch/commit message says
“probe” / `rtl8139_init_board()` accordingly.

## Mechanism verification (current source, file:line)

File: `linux/drivers/net/ethernet/realtek/8139too.c`

- Register: `Config1 = 0x52` (`:308`), in the register enum with
  `Config0 = 0x51`, `Config4 = 0x5A` (`:306-312`), `Cfg9346 = 0x50` (`:306`).
- Bits: `enum Config1Bits` (`:406-418`): `Cfg1_PM_Enable = 0x01` (`:408`),
  `LWAKE = 0x10` (`:412`, “not on 8139, 8139A”). `Config4` bit
  `LWPTN = (1<<2)` (`:432-435`).
- Chip gate: `tp->chipset >= CH_8139B` (`:857`). `CH_8139B` is enum value
  after `CH_8139/CH_8139_K/CH_8139A/CH_8139A_G` (`:482-487`). Version is
  identified from `TxConfig & HW_REVID_MASK` matched against
  `rtl_chip_info[]` (`:840-855`); entries from RTL-8139B onward mostly carry
  `HasLWake` (`:495-498`, `:530-559`, e.g. 8139B `:530-533`).
- Computation (`:858-864`):
  - `u8 new_tmp8 = tmp8 = RTL_R8 (Config1);` (`:858`, `tmp8` declared `:755`)
  - if `HasLWake` and `tmp8 & LWAKE`: `new_tmp8 &= ~LWAKE;` (`:860-862`)
  - unconditionally in this branch: `new_tmp8 |= Cfg1_PM_Enable;` (`:863`)
  - guard: `if (new_tmp8 != tmp8)` (`:864`)
- Bug (`:865-867`): unlocks `Cfg9346`, then
  `RTL_W8 (Config1, tmp8);` (`:866`) — writes the **old** value. `new_tmp8`
  is used only in the comparison. So `Cfg1_PM_Enable` is never set and
  `LWAKE` is never cleared by this path; the unlock/write/lock sequence is a
  silent no-op when the values differ.
- Adjacent correct analogue (`:869-876`): Config4 fixup re-reads
  `tmp8 = RTL_R8 (Config4)`, and writes the modified value
  `tmp8 & ~LWPTN` (`:873`). This confirms the intended pattern for Config1.
- Every other Config1 write checked:
  - Probe else-branch (pre-CH_8139B, `:877-882`): `tmp8 = RTL_R8(Config1);
    tmp8 &= ~(SLEEP|PWRDN); RTL_W8(Config1, tmp8);` — correctly writes the
    modified `tmp8`. Unchanged by this patch.
  - `rtl8139_check_media()` (`:1575`): a Config1 write of a literal
    duplex value, but inside `#if 0` (`:1573-1577`). Dead code, unchanged.
  - Read-only use at `:1590` (`RTL_R8(Config1)` in a debug print).
  - No other `RTL_W8(Config1, ...)` in the file (grep for `Config1`:
    enum `:308`, bits `:406-418`, probe `:858-881,879-881`, `#if 0` `:1575`,
    read `:1590`).
- Consequence context: `rtl8139_open()` at `:1398-1403` already assumes
  “magic packet scanning … is enabled when PM is enabled in Config1” for
  `CH_8139B`+ chips — consistent with probe intending to set
  `Cfg1_PM_Enable`. With the bug, PCI PM/WoL capability is left at the
  firmware/bootloader default instead of the driver fixup.
- Comment accuracy: there is no comment directly above `:857-868` describing
  the PM fixup (only `pr_debug("PCI PM wakeup")` at `:859`), so no comment
  update is needed; surrounding style/comments are preserved verbatim.

## Duplicate check (done FIRST, before creating the patch)

Results on 2026-12-11:

1. lore.kernel.org — **Anubis-blocked, honestly reported**:
   - `https://lore.kernel.org/all/?q=%228139too+Config1%22` via webfetch →
     “Making sure you're not a bot! … Anubis …” (v1.28.2).
   - `https://lore.kernel.org/all/?q=new_tmp8` via webfetch → same Anubis block.
   - `https://lore.kernel.org/all/?q=8139too+vendor-specific` via webfetch →
     same Anubis block.
   - Re-tried with `curl.exe -A Mozilla/5.0` for `?q=new_tmp8` → same Anubis
     challenge page. No lore result could be read.
2. Patchwork — **Anubis-blocked**:
   - `https://patchwork.kernel.org/search/?q=8139too+vendor-specific` via
     webfetch → Anubis block.
   - `https://patchwork.kernel.org/api/patches/?q=8139too+Config1` via
     webfetch and via `curl.exe` → Anubis block.
   - `https://git.kernel.org/.../log/.../8139too.c` via curl → Anubis block.
3. `websearch` tool → failed `HTTP 402` (same failure recorded in prior hunt).
4. GitHub mirror (torvalds/linux) commit search API — **succeeded, no hits**:
   ```
   repo:torvalds/linux 8139too Config1          total=0
   repo:torvalds/linux new_tmp8                 total=0
   repo:torvalds/linux 8139too vendor-specific  total=0
   repo:torvalds/linux 8139too PM_Enable       total=0
   repo:torvalds/linux rtl8139 Config1         total=0
   ```
   (GitHub code-search API returned 401 “Requires authentication”, so code
   search was not usable; commit-message search above is not a full-text
   diff search.)
5. Recent merged commits touching this file (GitHub API, titles only) show
   the usual `net:`/`eth: 8139too:`/`8139too:` prefixes (e.g.
   `net: Consistently define pci_device_ids…`, `eth: 8139too: fix calling
   napi_enable()…`, `8139too: use true,false…`) and none fixes Config1 /
   `new_tmp8`. The bug is still present at HEAD `36727e33dc6a`, which is
   itself proof no merged fix exists in this tree.

Conclusion: **no existing patch for this line was found**; lore/Patchwork
unmerged-patch status could NOT be verified due to Anubis (stated honestly,
not claimed as “no duplicate ever posted”). Per task instruction (“if Anubis
blocks, report honestly”), implementation proceeded. This is not a DROP:
no duplicate URL exists to report, and the in-tree bug at HEAD is verified.

Fixes tag: **omitted**. No introducing commit was identified: local tree is
shallow (1 commit), lore/git.kernel.org blame is Anubis-blocked, and GitHub
commit search for `new_tmp8`/`Config1` returned 0. No `Fixes:` line is
claimed without evidence. No `Reported-by:` (no syzbot bug known).

## Patch design

- File: `patches/8139too-config1-fix.patch` (only file created by this task
  besides this report; scratch copies only under `artifacts/tmp-8139/`).
- Change (1 line, `drivers/net/ethernet/realtek/8139too.c:866`):
  ```c
  -			RTL_W8 (Config1, tmp8);
  +			RTL_W8 (Config1, new_tmp8);
  ```
  Built via edited copy in scratch `a/`/`b/` + `git diff --no-index`,
  path prefixes normalised to `a/drivers/...` / `b/drivers/...`.
- Headers:
  - mbox `From 0000000000000000000000000000000000000000 Mon Sep 17 00:00:00 2001`
  - `From: Vaibhav Agarwal <contectforbusiness@proton.me>`
  - `Date: Fri, 11 Dec 2026 12:00:00 +0000`
  - `Subject: [PATCH] net: rtl8139: write computed PM-enable value to Config1 in probe`
    - Deviation from brief’s literal subject (“…write **the** computed…”):
      the word “the” was dropped so the full `[PATCH] …` subject is 72 cols
      (≤75); the brief version is 76 cols with `[PATCH]`. Meaning unchanged.
      Prefix `net: rtl8139:` kept — recent titles for this file mix
      `net:`/`eth: 8139too:`/`8139too:`, so no clearly different convention
      could be established (lore titles unavailable, Anubis).
  - Body ≤75 cols: problem (probe computes PM-enable fixup into `new_tmp8`
    but writes back unchanged `tmp8`, so PM enable/LWAKE-clear never takes
    effect), fix (write `new_tmp8`), consequence (PCI PM/WoL left at firmware
    default instead of driver fixup), explicit “No Fixes tag” + no-syzbot note.
  - `Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>` only.
    No `Fixes:`, no `Reported-by:`.
- Diffstat in patch header:
  ```
   drivers/net/ethernet/realtek/8139too.c | 2 +-
   1 file changed, 1 insertion(+), 1 deletion(-)
  ```
  Matches `git apply --stat` counts exactly (see validation).

## Validation (verbatim)

### git apply --check (in linux/)

```
$ git -C D:\bugs-in-linux\linux apply --check D:\bugs-in-linux\patches\8139too-config1-fix.patch
apply_exit=0
```

### git apply --stat (diffstat exactness)

```
$ git -C D:\bugs-in-linux\linux apply --stat D:\bugs-in-linux\patches\8139too-config1-fix.patch
 drivers/net/ethernet/realtek/8139too.c |    2 +-
 1 file changed, 1 insertion(+), 1 deletion(-)
stat_exit=0
```
Counts (1 file, 1 insertion, 1 deletion, 2 +- on the one file) match the
diffstat embedded in the patch header.

### checkpatch --strict (MSYS2 perl, from linux/ cwd)

Command (from `linux/` cwd, MSYS2 perl as specified):
`& D:\MSYS2\usr\bin\perl.exe scripts/checkpatch.pl --strict D:\bugs-in-linux\patches\8139too-config1-fix.patch`

Verbatim output:

```
Use of uninitialized value $maintained_status{"drivers/net/ethernet/realtek/813"...} in pattern match (m//) at scripts/checkpatch.pl line 1183.
Use of uninitialized value $maintained_status{"drivers/net/ethernet/realtek/813"...} in pattern match (m//) at scripts/checkpatch.pl line 1183.
WARNING: space prohibited between function name and open parenthesis '('
#40: FILE: drivers/net/ethernet/realtek/8139too.c:866:
+			RTL_W8 (Config1, new_tmp8);

CHECK: Avoid CamelCase: <Config1>
#40: FILE: drivers/net/ethernet/realtek/8139too.c:866:
+			RTL_W8 (Config1, new_tmp8);

total: 0 errors, 1 warnings, 1 checks, 8 lines checked

NOTE: For some of the reported defects, checkpatch may be able to
      mechanically convert to the typical style using --fix or --fix-inplace.

D:\bugs-in-linux\patches\8139too-config1-fix.patch has style problems, please review.

NOTE: If any of the errors are false positives, please report
      them to the maintainer, see CHECKPATCH in MAINTAINERS.
checkpatch_exit=1
```

**ZERO ERROR met**: `total: 0 errors, 1 warnings, 1 checks, 8 lines checked`
(exit 1 is due to the warning/check, not errors). The warning (“space
prohibited between function name and open parenthesis”) and check
(“Avoid CamelCase: <Config1>”) are on the pre-existing touched line —
`RTL_W8 (Config1, …)` spelling is the file’s existing style throughout
(unchanged by this patch except `tmp8` → `new_tmp8`); fixing them would
be unrelated churn and is intentionally not done. The two
`Use of uninitialized value … checkpatch.pl line 1183` lines are
checkpatch/MAINTAINERS-lookup noise under this environment, emitted
before any finding; they are not patch defects.

### git send-email --dry-run

```
$ git -C D:\bugs-in-linux\linux send-email --dry-run D:\bugs-in-linux\patches\8139too-config1-fix.patch
D:\bugs-in-linux\patches\8139too-config1-fix.patch
(mbox) Adding cc: Vaibhav Agarwal <contectforbusiness@proton.me> from line 'From: Vaibhav Agarwal <contectforbusiness@proton.me>'
(body) Adding cc: Vaibhav Agarwal <contectforbusiness@proton.me> from line 'Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>'
Dry-OK. Log says:
Server: localhost
MAIL FROM:<nekomeowpurr@proton.me>
RCPT TO:<contectforbusiness@proton.me>
From: vaibhav <nekomeowpurr@proton.me>
To: 
Cc: Vaibhav Agarwal <contectforbusiness@proton.me>
Subject: [PATCH] net: rtl8139: write computed PM-enable value to Config1 in probe
Date: Fri, 11 Dec 2026 15:07:07 +0530
Message-ID: <20261211093708.177-1-nekomeowpurr@proton.me>
X-Mailer: git-send-email 2.55.0.windows.1
MIME-Version: 1.0
Content-Transfer-Encoding: 8bit

Result: OK
sendemail_exit=0
```
Note: dry-run rewrites From:/Date:/Message-ID from local git config; exit 0
is the required criterion and is met. The patch file’s own headers remain
as specified above.

### Python scan: CR / trailing whitespace / line length

```
bytes 1894 CR 0
trailing_ws_bad_excluding_single_space_context []
maxlen 92
subject_line_len 81
```
- CR count 0 (LF only).
- No trailing whitespace except the single-space context lines that
  `git diff` emits for blank context lines inside the hunk (allowed).
- Long lines: only the `diff --git a/... b/...` header (92 cols, generated,
  not subject to the 75-col body rule). `subject_line_len 81` is the full
  `Subject: [PATCH] …` line including the 17-char `Subject: [PATCH] `
  prefix; the subject content itself is 72 cols. All body lines ≤75
  (asserted during assembly).

### Kernel tree untouched

`git -C linux status --porcelain` shows pre-existing modifications in
netfilter headers/sources and one litmus test — none are `8139too.c`, none
were made by this task (this task only read the kernel; the edited copy
lives in `artifacts/tmp-8139/b/`). No commit/push/build/QEMU run. Nothing
written to `C:\` by this task (shell tooling’s own log dir excepted).

## Files created by this task

- `patches/8139too-config1-fix.patch` (the patch)
- `findings3/fix-8139too-patch.md` (this report)
- Scratch only: `artifacts/tmp-8139/{a,b}/drivers/net/ethernet/realtek/8139too.c`,
  `artifacts/tmp-8139/build_patch.py`
