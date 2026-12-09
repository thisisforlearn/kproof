# AUDIT ROUND 3-B (FINAL) — guest producer + armed repro + checker v3 (kproof, 2026-12-09)

Scope (read-only except this file + synthetic logs under
`artifacts/audit3-guest/`): `findings/audit2-guest.md`,
`findings/fix3-guest.md`, `ci/scripts/repro-f2fs.sh`,
`ci/scripts/check-log.sh`, `ci/repro/f2fs-repro.c` (mask append
`:611-628`), kernel evict/fault paths at `D:\bugs-in-linux\linux`
(`fs/f2fs/{inode,node,data,super,namei,dir,file,f2fs,segment}.c/h`,
`fs/{inode,super,fs-writeback,buffer}.c`, `include/linux/fs.h`,
`mm/vmscan.c`, `arch/x86/kernel/dumpstack.c:140`, `lib/bug.c:260`),
patch v4 warn (`patches/f2fs-evict-fix.patch:75-85`, read-only grep
confirm per brief item 3). Nothing built/run/booted. Synthetic
checker runs executed under MSYS2 bash (§Synthetic tests).

Headline: checker v3, `kill_session`, and teardown derivation verify
correct. The guest producer does not. The decisive fact, missed in
rounds 2–3: **prune cannot evict a VFS-dirty inode at all**, and a
freshly created+written+chmodded file is VFS-dirty
(`I_DIRTY_SYNC|I_DIRTY_PAGES`). The only strand route is the silent
`-ENOENT` at writeback, and for a kernel-allocated new inode the
node-cache `LOCKED_CACHE` path makes that writeback heal FI
essentially always. Footer-only injection at rate 174 is, per mount,
almost certainly unreachable — and even if it fired on the writeback
path it suppresses rather than strands. Producer-trigger probability
per run: **~0.1–4% (LOW)**; see §B1 decomposition.

## BLOCKER

### B1. Producer is mechanically inert: drop_caches cannot prune a just-dirtied inode; the evict-time sync heals it (audit2 B1 NOT fixed)

Producer (`repro-f2fs.sh:292-313`): `printf x > "$mp/.kproof_dirty_…"`
(299), `chmod 600` (300), close, `echo 3 > drop_caches` (305),
`sleep 2` (311). Trace the dirtied new inode:

1. **It is VFS-dirty, so it is not on the inode LRU and prune skips
   it.** Create+write+chmod set FI via `f2fs_mark_inode_dirty_sync`
   (`fs/f2fs/inode.c:40-57`; FI_NEW_INODE cleared at link time in
   `fs/f2fs/dir.c:621-630`, so subsequent write/chmod do mark) →
   `mark_inode_dirty_sync` → VFS `I_DIRTY_SYNC`
   (`fs/fs-writeback.c:2716-2785`, `->dirty_inode` sets
   `FI_DIRTY_INODE` at `fs/f2fs/super.c:1919-1944,1970-1976`);
   chmod ends `f2fs_setattr` with unconditional
   `f2fs_mark_inode_dirty_sync(inode,true)`
   (`fs/f2fs/file.c:1274`); the 1-byte write adds `I_DIRTY_PAGES`.
   Lazytime (mount opts carry `lazytime`) only defers *timestamp*
   updates (`inode_time_dirty_flag`, `fs.h:1722-1727`); mode/size
   changes are real `I_DIRTY` — the brief's "lazytime dirty" hope
   does not apply to write+chmod.
   `__inode_lru_list_add` refuses dirty inodes
   (`fs/inode.c:555-556`: `I_DIRTY_ALL` → return), and
   `inode_lru_isolate` *removes* (does not evict) any inode with
   state bits beyond `I_REFERENCED|I_METADATA_WRITEBACK`
   (`fs/inode.c:966-974`) — dirty check precedes the mapping
   invalidation at `:988-1007`. It is also dentry-pinned
   (path-created name stays in dcache; `icount>0` skip at
   `:966`). `drop_slab` does loop passes (`mm/vmscan.c:494-509`),
   but no pass ever makes a dirty inode evictable. The producer's
   immediate `drop_caches` is a no-op for its own inode.
2. **First writeback heals it.** Between producer-dirtying and any
   eviction, writeback happens at the repro's remount-RO
   (`sync_inodes_sb`+`f2fs_sync_fs`, `fs/f2fs/super.c:3017-3022`,
   reached from call 2 at `f2fs-repro.c:2258-2259` milliseconds
   after the producer's window), at umount
   (`generic_shutdown_super`: `sync_filesystem` at `fs/super.c:702`
   before `evict_inodes` at `:709`), or by the periodic flusher.
   `f2fs_write_inode` (`inode.c:783-814`) → `f2fs_update_inode_cache`
   (`:755-781`): for a new inode the node-cache entry was made
   uptodate at creation (`f2fs_new_node_cache`,
   `fs/f2fs/node.c:1453-1458`) and stays in `NODE_CACHE`, so
   `read_node_cache` returns `LOCKED_CACHE` (`node.c:1492-1497`),
   footer sanity passes (footer filled at create, `:1454`), and
   `f2fs_update_inode` clears FI (`inode.c:665` via
   `f2fs_inode_synced`, `super.c:1946-1963`). Healed. VFS dirty bits
   are cleared by `__writeback_single_inode` regardless
   (`fs-writeback.c:1842-1875`), so a healed inode is then clean
   and prune-evitable — with FI already clear, no BUG/warn.
3. **The evict-time metadata sync the brief asked to re-trace is
   not a rescue either way for f2fs**: `evict()` syncs only if
   `I_METADATA_WRITEBACK` is set (`fs/inode.c:824-826`), and f2fs
   never sets that bit (no `I_METADATA_WRITEBACK`/`sync_lazytime`
   op anywhere in `fs/f2fs/`; the bit is set only by buffer-head
   metadata in `fs/buffer.c:652-654`). So eviction *would* go
   straight to `f2fs_post_evict_inode` (`inode.c:1049`) with FI
   intact — if an inode could reach eviction still VFS-dirty.
   Via LRU it cannot (point 1); via `evict_inodes` it cannot
   without first passing the healing sync (point 2); via
   `iput_final` it cannot while `i_nlink>0`.
4. **The sole stranding route is `-ENOENT` returning 0 from
   `f2fs_write_inode`** (`inode.c:766-767`, silent; contrast
   `-EFSCORRUPTED` → `stop_checkpoint` at `:769-776` → CP_ERROR →
   guard at `:986-988` suppresses BUG *and* patched warn alike).
   `-ENOENT` needs `read_node_cache` to see NAT `NULL_ADDR/NEW_ADDR`
   (`node.c:1504-1508`) with the node cache not uptodate. For the
   producer's new inode, NAT state is kernel-made: free nids come
   only from `NULL_ADDR` NAT entries (`scan_nat_block`,
   `node.c:2515-2519`; a `NEW_ADDR` entry aborts the scan with
   `-EFSCORRUPTED`), `f2fs_new_node_cache` *rejects* creation
   (`-EFSCORRUPTED`, `node.c:1433-1444`) if the allocated nid's NAT
   entry is anything but `NULL_ADDR`, and on success sets
   `NEW_ADDR` **in the in-memory NAT entry of an uptodate node
   cache** (`node.c:1446-1458`) — i.e. writeback takes the LOCKED
   path and heals. Corrupted-NAT aliasing (nid also owned by an
   image inode) likewise yields either create-failure (logged by
   producer as write-fail, no inode) or a LOCKED heal overwriting
   the shared entry's footer. There is **no evidence** — in code
   or packet — that image NAT truncation reaches a guest-created
   nid as an ENOENT strand; the mechanism above shows the kernel
   will not hand out such a nid in a strandable state.

Timing makes it worse, not better. The repro cycle per worker
(`f2fs-repro.c:853-885` loop; `execute_one` `:819-847` returns on
event-done, not on the 4050/50 ms timeouts; calls mount `:2233`,
chmod `:2245`, bind-remount-RO `:2258-2259`) leaves the mount RW
only between mount-return and remount-RO — roughly the chmod call,
~1–5 ms of a ~100–500 ms cycle (mount recovery + checkpointing
remount + `remove_dir` umount/unlink). Producer scans every ≥2 s
(`sleep 2` plus per-mount `drop_caches` work) from one loop, all
6 workers phase-locked from a common fork start
(`f2fs-repro.c:2277-2282`). Script handling of mounts vanishing
mid-loop is correct (printf/chmod/drop_caches failures logged,
loop continues, `set -u` only — `repro-f2fs.sh:299-311`), so
catching a RW mount is plausible over 90 s; it just cannot strand.

**Honest producer probability per CI run** (keep = baseline leg
BUGs or patched leg warns *via the producer*):
P(catch RW window and create+write+chmod succeed) ≈ 0.15–0.7
(phase-locking + 2 s aliasing dominate; ~15–45 scans/run) ×
P(create succeeds on corrupted root dir) ≈ 0.5–0.9 ×
**P(strand | dirtied new inode) ≈ 0.01–0.05** (needs ENOENT at
writeback, which point 4 argues is ~impossible for kernel-allocated
nids; residual is unknown image aliasing) × P(guard clear at
evict | strand; no prior genuine-corruption stop_checkpoint on
that sbi) ≈ 0.5–0.9 → **≈0.1–4% per run**. The unaided repro route
(chmod of image `./file0` inside the mount, `f2fs-repro.c:2244-2245`
with `chdir=1`) is not evidenced either (audit2 B1) and is not
improved by v3. `fix3-guest.md` residual #1 ("likely but not
guaranteed") understates this by orders of magnitude: the failure
is not race luck, it is LRU dirty-exclusion + LOCKED-heal, both
deterministic in code.

Demanded fix (any, with serial evidence naming the evicted ino):
(a) restore the *full* syzbot fuzzer program for extid
5c81eb8c0a380fa578b5 (the one that produced the kswapd-prune crash
on nid 29) instead of the minimized mount/chmod/remount — the
minimized program was never shown to strand anything;
(b) identify in-image a non-root inode whose NAT entry is
truncated *after* its node-cache entry is dropped (guest-visible
evidence: ino dirtied, writeback ENOENT-stranded, later evict
warns/BUGs with that ino) and target it — note a dirty inode still
cannot be prune-evicted until a writeback strand makes it
VFS-clean-but-FI-dirty, which is exactly the sequence to engineer
and log; or (c) accept an instrumented kernel-side producer.
Do not re-run hoping the 2 s scan luck changes the LRU rules.

### B2. Footer-only mask at rate 174: injection almost surely never fires per mount — and firing on writeback would suppress, never strand (audit2 M1 half-fixed)

Mask now `fault_type=2097152` (bit 21), rate 174
(`f2fs-repro.c:624`). Verified correct parts: read-path footer hits
set only `SBI_NEED_FSCK` + warn + `-EFSCORRUPTED` to the caller
(`fs/f2fs/node.c:1581-1595`; `f2fs_handle_error` does not set
CP_ERROR) — guard stays clear. The manufactured-suppression
surface of the full mask (bits 2,3,7,9,…,20) and bit 9's fake
delete-path warns (`inode.c:909-910` → heal at `:958-964`) are
gone. M1's *direction* is fixed.

But the shared counter (`fs/f2fs/f2fs.h:2149-2169`) increments
only on calls with the type bit set — with footer-only that is
exactly the footer-sanity calls, per fresh sbi (per mount), firing
at 174, 348, … Footer-eligible calls per mount this program makes:
root iget at mount (1, +xattr node), orphan/recovery igets (few),
per-cycle `__get_node_cache` sanity (`node.c:1639`, incl. LOCKED
hits), checkpoint `write_node_cache` sanity per dirty node
(`node.c:1811-1815`, remount-RO sync + umount sync: a handful).
Order **10–50 per mount, ≪174**, and each worker mount is a new
sbi, so the counter resets every cycle. Hundreds of mounts do not
accumulate. Probability the 174th footer call is ever reached in a
mount: low (<10%, only via pathological recovery validating
>174 nodes, which `build_node_manager` does not do — NAT scan at
`node.c:2497-2528` performs no footer sanity). If reached, the
effect depends on the caller at phase 174: read/get path →
benign `-EFSCORRUPTED` to one op, counter resets (fault *not*
disarmed); `f2fs_update_inode_cache` writeback path
(`inode.c:769-776`) or checkpoint node write (`node.c:1811-1815`)
→ `stop_checkpoint` → CP_ERROR + `FAULT_ALL` memset → that mount
can never BUG/warn again. Either way injection **never creates**
the `-ENOENT` strand (footer fire yields `-EFSCORRUPTED`, the
suppressing error). So the "armed" repro is armed in name only:
the arming line prints (see Verified OK) but no injection fires,
and none needs to — if the image strands an inode it does so
unaided. `fix3-guest.md` residual #4 ("whether 174 eligible calls
occur … is empirical") is too generous; per-mount call counting
in code bounds it well below 174 for this program.

Demanded fix: either drop fault opts and claim the image route
honestly (with B1 evidence), or prove reachability with
per-mount `inject_count` evidence and require no prior
`Stopped filesystem`/`stop_checkpoint` on the warn/BUG mount.
Retuning the rate down (e.g. ≤10) makes every mount fire early
and turns surviving mounts into phase roulette whose writeback
hits suppress — strictly worse unless paired with a real strand
producer. Fix the stale header too: `f2fs-repro.c:9-10` still
advertises type `0x3bfe8c`.

## MAJOR

### M1. Checker window (30 lines) demonstrably brittle under interleaving — widen it

`check-log.sh:52,84` requires a post frame/RIP within 30 lines of
the BUG line. Nominal spacing is fine (BUG print `lib/bug.c:260`;
RIP `%pS` at `dumpstack.c:140` ~3–4 lines later; Call Trace frame
~15–18). But synthetic case 08 (40 filler lines between BUG and
inlined RIP, realistic under 6 workers' mount/checkpoint printk +
userspace serial writes landing inside the oops window) FAILs.
There is no upside to 30 vs 60–100: only `f2fs_post_evict_inode`
emits the 988 BUG (`inode.c:988` is the sole post BUG; pre is 877
and its window is explicitly skipped, `check-log.sh:72-75`), so a
wider window cannot false-anchor. Demand: window ≥60, or anchor
on the RIP line specifically (RIP naming post within the window
is already alt 3 of the regex). Also note the both-877-then-988
log PASSes (synthetic 07, checker continues past 877) — unreachable
under `oops=panic`, harmless, keep.

### M2. Arming attribution is anywhere-in-log; panic still not required (audit2 M7 half-fixed)

`ARMING_RE` (`check-log.sh:63`) is required in both modes
(`:93,107`) — good — but anywhere in the log, not before the
BUG/warn. An arming line from a *later* mount retroactively
"proves" an earlier crash. In practice the crashing/warning mount
itself printed `build fault injection rate: 174` at mount-opt
apply (`fs/f2fs/super.c:1774-1776` → `:92`, unratelimited
`f2fs_info`, per mount reaching apply-options), so ordering the
requirement (arming lineno < BUG/warn lineno) costs nothing and
closes the hole. False-fail risk of the current requirement is
low: hundreds of mounts print it; serial loss of *all* copies is
implausible, and the crashing mount's own line precedes the BUG
by construction (drain truncation eats tails, not this). Demand:
order-aware arming. Related residue: `expect-crash` still does not
require `Kernel panic`, and guest `panic_on_oops=1` failure is
only logged, not `mark_fail` (`repro-f2fs.sh:105`). If that write
ever failed, a non-fatal 988 oops PASSes crash mode while the
guest runs on — signature still proves the BUG fired, but demand
panic-in-log for crash PASS and `mark_fail` on the sysctl write
for hygiene. (Clean mode's any-BUG + panic gates at
`check-log.sh:103-106` are correct and verified.)

### M3. Budget arithmetic no longer bounds the new cleanup costs (loud direction, still wrong)

Nominal formula unchanged: 3×30 + 3×15 = 135 s < 240 s watchdog
(`repro-f2fs.sh:146-151`; watchdog at `:89-94`). But per-iteration
allowance must now also cover: producer-stop poll ≤5 s (`:343-351`),
group-kill loop ≤5×1 s (`:365-372`), `kill_session` ≤5 scans each
spawning sed+2×awk *per /proc pid* (`:255-267`) plus final
`session_has_live_members` rescan (`:275`) — in a TCG guest with
~100+ pids each scan is plausibly 1–5 s, i.e. up to ~25 s/iteration
worst case — and teardown's two global `drop_slab` loops +
≤6 umounts each paying `sync_filesystem`+checkpoint on a corrupted
fs with no timeout (`:163-203`). Worst case exceeds 240 s →
watchdog `poweroff -f` mid-iteration → clean leg false-FAILs
(loud), crash leg unaffected if BUG already printed. No false-PASS
risk, hence Major not Blocker. Demand: recount with measured scan
costs (or cheaper scan: single awk pass instead of sed+2 awk per
pid), and time-box or explicitly de-claim the 15 s allowance.

### M4. Residuals fix3 explicitly left open — still open, both loud

(a) Busybox `setsid`/`kill -9 -pgid`/`wait` rc=137 probe (audit2
M4) still absent. Analysis: non-interactive ash background jobs
are not pgrp leaders, so busybox `setsid` should not fork and
`wait` on a SIGKILLed leader should yield 128+9=137
(`repro-f2fs.sh:326-331,383-385`). If it ever forked: `wait`
returns 0 at once, rc≠137 → `mark_fail` (loud), `kill_session`
scans the wrong session id, teardown umounts under a still-running
repro and fails busy → `teardown_ok=0` (loud). No false PASS in
either mode. Probe is cheap; demand it in preflight.
(b) Preflight loop0-only (`repro-f2fs.sh:121-125`) + no
`command -v awk/sed/umount` checks (audit2 M6): if awk were
missing, producer/teardown mount lists are silently empty,
`teardown_ok` derivation (`:192-197`) passes vacuously guest-side,
but clean-mode checker still FAILs (no warn) — loud at CI level.
Demand loop0..5 + tool checks.

## MINOR

- **m1. `kill_session` verify (mostly praise, two nits).** Field
  derivation is correct: after `sed 's/^.*) //'` (greedy to last
  `) `), stripped `$1`=state … `$4`=session = original field 6
  (`repro-f2fs.sh:232-244,255-267`). Synthetic stat test
  (`artifacts/audit3-guest/stat_parse_test.sh`, MSYS2 sh):
  leader `4242 (f2fs-repro) S … sess=4242`, escaped grandchild
  `99 (f2fs-repro) D 4242 4300 4242 … → pgrp=4300 sess=4242`
  correctly caught by session despite `setpgrp` (repro
  `setup_test`, `f2fs-repro.c:788-795`). comm is `f2fs-repro`
  (10 chars, no spaces/parens) for leader, workers and
  grandchildren (all forks of the same binary; threads share the
  leader's /proc entry); `(deleted)` suffixes appear in
  `/proc/<pid>/exe`, never in stat comm, so parsing is robust —
  greedy-to-last-`)` even survives a hypothetical `) ` inside comm
  (synthetic check). Fork-during-scan race is closed by rescans:
  a late grandchild inherits the session and is caught next pass;
  after the final empty rescan nobody live remains to fork.
  D-state survivors correctly fail (`:275-278`). Nits: (i) a
  producer stuck in D-state on a hung mount survives its SIGKILL
  fallback (`:354-356`, not in the repro session so `kill_session`
  never targets it) and may resume as a second producer next
  iteration after the stop flag is removed (`:323`) — extra
  dirtying only, loudly interleaved in logs; (ii) killer-subshell
  orphan `sleep` residue (audit2) unchanged, harmless.
- **m2. rc=137 count anchoring (audit2 m3, still open).**
  `check-log.sh:110` counts bare `finished rc=137` substrings,
  ≥2 of a guest-gated 3. Any stray same-substring line counts.
  Anchor to `F2FS-REPRO: iteration .* finished rc=137`. Low risk:
  guest `done` already requires `fail_flag=0` (`repro-f2fs.sh:412`).
- **m3. Stale-log acceptance (audit2 m5, still open).**
  `check-log.sh:36-37` checks existence/non-emptiness only, no
  `Linux version` banner. Fresh CI runners mask it; local flow
  does not. (My synthetic logs include a banner; checker ignores it.)
- **m4. 877 risk after mask trim: low but not zero.** Footer-only
  removes the write/truncate fault bits; producer/repro dirties
  are metadata-only and `f2fs_pre_evict_inode` truncates pages
  before the 877 check (`inode.c:871-877`), so 877 needs dirty
  pages surviving truncation — unlikely. Checker correctly FAILs
  877-only in both modes (synthetic 03). No action demanded beyond
  B1's evidence requirement.

## Verified OK (actual code + executed synthetics)

- **B2 (checker RIP) FIXED.** `POST_EVICT_RE` alt forms
  (`check-log.sh:52`): non-inlined `+0x` frame, inlined
  `… [inline]`, any `RIP:.*f2fs_post_evict_inode` — covers both
  dumpstack renderings (`dumpstack.c:140` `%pS`). Synthetic 01
  (inlined) PASS, 02 (non-inlined) PASS. 877-window rejection
  (`:72-75`) works with a post frame planted inside (03 FAIL,
  correct message). Window size is the only remaining issue (M1).
- **B3 (warn collision) FIXED.** Patch v4 renders
  `"%s: inode is dirty, ino:%llu", __func__` via unratelimited
  `f2fs_warn` inside `f2fs_post_evict_inode`
  (`patches/f2fs-evict-fix.patch:78-85`), i.e. literally
  `f2fs_post_evict_inode: inode is dirty, ino:` = `WARN_RE`
  (`check-log.sh:59`). Delete-path warn
  (`f2fs_evict_inode: inode is dirty, ino:`, `inode.c:959-961`)
  cannot match (missing `post_`). Synthetic 04 (delete-warn only)
  FAILs clean; 09 (post warn) PASSes. Ratemlimit-bucket false-fail
  (audit2 m2) closed patch-side. Checker↔patch coupling is now
  load-bearing and correct — they must land together.
- **M3/M5 (session kill, teardown) FIXED in derivation.**
  `kill_session` by session field 6 (`repro-f2fs.sh:250-279`)
  closes the `setpgrp` blind spot (m1 above, synthetic-verified).
  `teardown_ok` is now purely outcome-derived with remaining-mount
  rescan and loop-break (`:163-203,401-406`); prune-first ordering
  is correct as far as it goes (it just cannot prune dirty inodes,
  B1). Producer stop polling is zombie-aware (`:343-359`).
  `done` gating (`:412`) sound.
- **Arming line mechanics.** Printed per mount at opt-apply
  (`super.c:1774-1776,92`), before any evict on that mount;
  requirement in both modes (`check-log.sh:93,107`) is a low
  false-fail risk (03/05/10 synthetics). Only attribution
  ordering is missing (M2).
- **Mask append** (`f2fs-repro.c:611-628`): literal
  `,fault_injection=174,fault_type=2097152` = 39 chars, guard
  `cur_len+39 < 256` unchanged and correct for the 42-char blob;
  f2fs branch exclusivity unchanged. (Header comment stale, B2.)
- **Syntax:** MSYS2 `bash -n` both scripts rc=0; `sh -n`
  repro-f2fs.sh rc=0 (executed this round).

## Synthetic tests (executed, artifacts/audit3-guest/)

Harness `gen_and_run.py` (real checker via MSYS2 bash), results
10/10 as predicted — including the two adversarial expectations
(07 PASS = both-877-then-988 accepted; 08 FAIL = 30-line window):

| # | Case | Mode | Expected | Got (rc) |
|---|---|---|---|---|
| 01 | inlined RIP crash, armed | crash | PASS | PASS (0) |
| 02 | non-inlined `+0x` crash, armed | crash | PASS | PASS (0) |
| 03 | 877-only, post frame inside window, armed | crash | FAIL | FAIL (1) “only … 877” |
| 04 | delete-path warn only + done + 3×137, armed | clean | FAIL | FAIL (1) post warn never fired |
| 05 | inlined crash, **no** arming line | crash | FAIL | FAIL (1) arming evidence |
| 06 | post warn **and** BUG 988 present, armed | clean | FAIL | FAIL (1) still BUGs |
| 07 | extra: 877 then 988 (oops=panic off) | crash | PASS | PASS (0) |
| 08 | extra: RIP 40 lines after BUG (interleaving) | crash | FAIL | FAIL (1) window |
| 09 | extra: post warn + done + 3×137, armed | clean | PASS | PASS (0) |
| 10 | extra: post warn, no arming line | clean | FAIL | FAIL (1) arming evidence |

## Verdict: NO-GO

Checker v3 is sound modulo M1/M2/minors; guest plumbing
(`kill_session`, teardown, producer lifecycle) is correct and
loud-direction. But the test's reason to exist — producing a
stranded `FI_DIRTY_INODE` inode in this minimized repro — is
still not engineered: the new producer dirties inodes that kernel
rules forbid prune from evicting and guarantee the remount/umount
sync heals, and footer injection at 174/mount almost certainly
never fires and could only suppress if it did. Expected outcome
of running CI now: baseline leg times out with no BUG, patched
leg FAILs with no warn — a full-price false negative, with logged
producer "dirtied … pruning" lines giving false confidence that
the B1 route was exercised.

Minimum to re-audit: (1) a named strand producer with serial
evidence (evicted ino + how its writeback ENOENT-stranded, or the
full syzbot program restored) per B1; (2) injection justified by
per-mount counts or removed per B2, stale header fixed;
(3) checker window ≥60 + order-aware arming + panic-in-crash (M1/M2);
(4) budget recount (M3); (5) setsid probe + loop/tool preflight (M4).
Items (3)–(5) are small; (1) is the gating work and is not a
shell-script tweak.
