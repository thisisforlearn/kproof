# Audit core hunt — findings8/audit-hunt.md

Date: 2026-12-15. Kernel: READ-ONLY tree at `D:\bugs-in-linux\linux`, HEAD `36727e33d`.
Scope (exclusive, bugs only): `kernel/audit.c`, `kernel/auditfilter.c`, `kernel/auditsc.c`,
`kernel/audit_tree.c`, plus the `audit*.c` companions `kernel/audit_watch.c` /
`kernel/audit_fsnotify.c` where they implement the in-scope rule/tree/watch lifetime.
Scope files were clean in `git status` before and after the hunt; nothing was modified,
built, run, or committed. Every line citation below was re-read at the cited location
after the hypothesis was formed.

## HARD GATE — duplicate search (lore / PatchWork / syzbot): BLOCKED → all findings UNVERIFIED

Recorded attempts on 2026-12-15:

- Web search (5 targeted queries: exe-mark autoremove UAF; kauditd retry-queue wait;
  `auditd_reset` ABA; `audit_sig_lsm` race; `AUDIT_STATUS_BACKLOG_WAIT_TIME` length check):
  all returned HTTP 402 (search backend unavailable).
- Direct fetch of `https://lore.kernel.org/all/?q=audit_autoremove_mark_rule+UAF` and
  `https://patchwork.kernel.org/project/linux-audit/list/`: both returned an Anubis
  bot-wall ("Making sure you're not a bot!") — no content retrieved.
- Direct fetch of the syzbot upstream fixed list: response exceeded the fetch size
  limit — no targeted result retrieved.

Consequence per instructions: no duplicate could be confirmed or excluded for any
finding. **Every finding below is therefore UNVERIFIED for duplication and must not be
submitted until lore.kernel.org, PatchWork (linux-audit), and the syzbot dashboard are
re-checked from an unblocked browser/session.** If a re-check finds a duplicate, drop
that finding. Scores are discounted accordingly for the "mergeable" dimension; the
proof-feasibility component is scored on QEMU-guest testability as instructed.

## Summary table

| # | Finding | File:line (core) | Severity | Proof in QEMU guest | Overall /5 | Dup status |
|---|---------|------------------|----------|---------------------|-----------|------------|
| F1 | Exe-mark backpointer UAF: `mark->rule` dereferenced before `audit_filter_mutex`, entry freed via `call_rcu` by watch-update/del/LSM-update paths | `audit_fsnotify.c:157-163`, `auditfilter.c:1044-1065` | High (KASAN UAF) | Race loop, KASAN; needs CPU saturation | **3** | UNVERIFIED (blocked) |
| F2 | kauditd sleeps with records stranded in retry queue: wait condition only checks `audit_queue` | `audit.c:953-954`, `917-925`, `633-637` | Medium (indefinite record delay) | Deterministic-ish netlink test | **3** | UNVERIFIED (blocked) |
| F3 | `auditd_reset()` pointer-identity ABA: stale snapshot address can match a newly registered connection after RCU free + slab reuse | `audit.c:686-705`, `549/569-570`, `896-937` | Medium (new auditd silently disconnected) | Statistical loop | **2** | UNVERIFIED (blocked) |
| F4 | `audit_sig_*` multi-field store race: pid/uid/lsmprop written and read with no lock/snapshot | `audit.c:137-139`, `2770-2776`, `1521-1536` | Low–Med (forensic mismatch; torn ctx/len) | KCSAN hammer (easy) | **2** | UNVERIFIED (blocked) |
| F5 | `AUDIT_SET` backlog-wait-time length check compares against header-inclusive `nlmsg_len`, accepts truncated messages | `audit.c:1382-1387` (vs `1273`, `1296-1298`) | Low (privileged-only correctness) | Deterministic 5-line netlink send | **2** | UNVERIFIED (blocked) |

---

## F1 — Exe fsnotify mark backpointer dereferenced unlocked; owning entry freed via `call_rcu` (UAF)

**Overall 3/5** (severity 4, proof feasibility 2, mergeability unknown — dup UNVERIFIED).

### Evidence (re-read)

- `kernel/audit_fsnotify.c:157-163` — `audit_autoremove_mark_rule()` reads the
  backpointer and derives the entry **before any lock**:
  `rule = audit_mark->rule; entry = container_of(rule, ...); audit_mark_log_rule_change(...); audit_del_rule(entry);`
  `audit_mark_log_rule_change()` (`audit_fsnotify.c:126-141`) then dereferences
  `rule->filterkey` / `rule->listnr`.
- `kernel/audit_fsnotify.c:182-183` — reached on `FS_DELETE_SELF|FS_UNMOUNT|FS_MOVE_SELF`
  from `audit_mark_handle_event()`. Nothing in the handler re-validates that the mark is
  still alive or that `mark->rule` still points at a live, listed rule.
- `kernel/audit_fsnotify.c:144-148` — `audit_remove_mark()` destroys/puts the mark but
  never clears `audit_mark->rule`.
- The entry is freed (classic RCU) immediately after the exe mark is removed, in three
  independent, in-scope paths:
  - `kernel/auditfilter.c:1061-1065` (`audit_del_rule`): `audit_remove_mark_rule()` then
    `call_rcu(&e->rcu, audit_free_rule_rcu)`.
  - `kernel/audit_watch.c:305-308` (`audit_update_watch`): `audit_remove_mark(oentry->rule.exe)`
    then `call_rcu(&oentry->rcu, audit_free_rule_rcu)` for the replaced old entry.
  - `kernel/auditfilter.c:1415-1434` (`update_lsm_rule`): `audit_remove_mark(entry->rule.exe)`,
    list replacement, then `call_rcu(&entry->rcu, audit_free_rule_rcu)`.

### Why it is a bug

fsnotify event delivery holds the mark object alive (SRCU iteration in `fsnotify()`),
but `audit_entry` lifetime is governed by **classic `call_rcu`**, a different grace-period
domain that does not wait for fsnotify SRCU readers or for a handler blocked on
`audit_filter_mutex`. The autoremove handler reads `mark->rule` (and
`container_of` → `entry`) with no lock, and the first thing `audit_del_rule` does under
the lock is dereference that entry (`auditfilter.c:1044-1045`, `audit_find_rule(entry, ...)`).
If a concurrent watch-update / netlink delete / LSM rule update removes the exe mark and
the RCU grace period expires while an event handler is (a) between SRCU mark selection
and the `mark->rule` read, (b) between the two fsnotify groups of one `fsnotify()` call
(watch group first, exe group second), or (c) blocked on `audit_filter_mutex` inside its
own `audit_del_rule`, the handler dereferences freed `audit_entry`/`audit_krule` memory.
`audit_remove_mark()` never nulls the backpointer, so there is no in-band validity signal.

Note the contrast with the watch group: `audit_watch_handle_event` only touches
`parent->watches` after taking `audit_filter_mutex`, and removal unlinks entries before
freeing them — that path did not yield this bug (see "examined and rejected").

### Trigger sketch (QEMU guest, CONFIG_AUDIT/AUDITSYSCALL/KASAN on)

1. As guest root: add a rule carrying both `AUDIT_WATCH` and `AUDIT_EXE` for a file in a
   directory `D` (both field types are accepted on one rule in `audit_data_to_entry`).
2. Hammer from unprivileged threads in `D`: rename the watched file back and forth
   (drives `audit_update_watch` → exe-mark removal + `call_rcu` free of the old entry),
   and rename `D` itself back and forth (drives `FS_MOVE_SELF` to both groups).
   Saturate CPUs to widen preemption windows between fsnotify group handlers and around
   the mutex handoff. Optionally run an `auditctl`-style add/delete loop for the same
   exe rule from the privileged test process as the competing deleter.
3. Expected (buggy) result: KASAN UAF splat reading `audit_mark->rule` in
   `audit_autoremove_mark_rule` (`audit_fsnotify.c:159-163`), in
   `audit_mark_log_rule_change` (`:126-141`), or in `audit_find_rule` via
   `audit_del_rule` (`auditfilter.c:1044-1045`).

### Fix sketch (for the eventual patch, not applied)

Do not consume `mark->rule` before locking. In the autoremove path, take
`audit_filter_mutex` first, then verify a live rule still owns the mark (e.g. scan the
rule lists for `rule->exe == audit_mark`, or clear `audit_mark->rule` under the same
mutex in `audit_remove_mark()` before any `call_rcu` free and check it under the mutex),
and only then log/delete that validated entry. The `audit_update_mark` branch
(`audit_fsnotify.c:178-181`) only touches the mark itself and is not part of this bug.

---

## F2 — kauditd can sleep indefinitely with records stranded in the retry queue

**Overall 3/5** (severity 3, proof feasibility 4, mergeability unknown — dup UNVERIFIED).

### Evidence (re-read)

- `kernel/audit.c:953-954` — the kauditd loop sleeps on
  `wait_event_freezable(kauditd_wait, skb_queue_len_lockless(&audit_queue) ? 1 : 0)`.
  Only the main queue is in the condition, despite the comment at `949-952` ("we want to
  wake up if there is anything on the queue, regardless of if an auditd is connected").
- `kernel/audit.c:917-920` — retry-queue flush errors go through `kauditd_hold_skb`.
- `kernel/audit.c:633-637` — on `-EAGAIN`, `kauditd_hold_skb` puts the record **back on
  `audit_retry_queue`**.
- `kernel/audit.c:818-824` — in `kauditd_send_queue`, an `-EAGAIN` failure is converted
  to `rc = 0` after the error hook runs, so the retry flush "succeeds" (return 0),
  `kauditd_thread` proceeds to `main_queue` (`audit.c:932-935`, which likewise rotates
  failed main-queue records into the retry queue via `kauditd_retry_skb`,
  `audit.c:666-678`), reaches the wait at `:953`, and — if `audit_queue` is now empty —
  sleeps even though `audit_retry_queue` is non-empty.
- All `kauditd_wait` wakeups are record/registration driven (`audit_log_end`
  `audit.c:2824`, backlog wait `audit.c:1939`, post-control penalty `audit.c:1635`,
  auditd registration `audit.c:1361`). Nothing wakes kauditd when the auditd socket
  drains. So once the socket buffer frees up, the stranded records are only delivered
  when some *new* audit record (or a re-registration) happens to wake the thread. On an
  otherwise idle system the last records can be withheld indefinitely — including the
  paradoxical steady state where auditd is blocked reading and kauditd is blocked
  waiting for a record that will never come.

The hold queue has the analogous shape (`kauditd_rehold_skb`, `audit.c:600-604`, via
`audit.c:908-910`), but stranded retry-queue records with a *live* auditd connection
are the clean, reachable case.

### Proof sketch (QEMU guest, deterministic)

1. Test auditd: raw `NETLINK_AUDIT` socket, send `AUDIT_SET` with `AUDIT_STATUS_PID`
   (+`ENABLED`), set a small `SO_RCVBUF`, then deliberately do not read.
2. Generate audited exit records (e.g. an `AUDIT_EXIT` rule + many `openat`/`execve`)
   until the socket fills and kauditd rotates records into the retry queue (`-EAGAIN`
   path above; `audit_lost` stays 0 if limits are generous).
3. Now read/drain the socket until it would block, then go idle for several seconds with
   **no new audited events**. Buggy kernel: remaining records do not arrive. Then emit
   exactly one dummy audited event: the stranded records flush out.
   Fixed kernel: stranded records arrive during the idle window with no dummy event.

### Fix sketch

Include `audit_retry_queue` (and, when connected, `audit_hold_queue`) in the
`kauditd_wait` condition at `audit.c:953-954`, with a timed wait/backoff so a persistently
congested socket does not busy-loop (each flush attempt already blocks up to the socket
send timeout, `sk_sndtimeo = HZ/10` at `audit.c:1710`, which bounds the retry rate).

---

## F3 — `auditd_reset()` address-identity check is ABA-vulnerable after RCU free + slab reuse

**Overall 2/5** (severity 3, proof feasibility 2, mergeability unknown — dup UNVERIFIED).

### Evidence (re-read)

- `kernel/audit.c:686-689` documents the design: the `@ac` pointer "should never be
  dereferenced… you can only compare the memory address". `auditd_reset()` enforces
  exactly that at `audit.c:701-705`: if `ac != ac_old` (current connection), bail out.
- `kernel/audit.c:549, 563-570` — `auditd_set()` allocates a fresh `auditd_connection`
  (`kzalloc_obj`), installs it, and `call_rcu`-frees the predecessor
  (`auditd_conn_free`, `audit.c:517-525`, `kfree`s the object).
- Stale snapshots are held across a sleepable send: `kauditd_thread` snapshots
  `ac`/`net`/`portid` under RCU at `audit.c:896-905`, drops the RCU lock, then sends
  (each `netlink_unicast` can block up to the 100 ms `sk_sndtimeo`, `audit.c:1710`);
  on failure it calls `auditd_reset(ac)` at `audit.c:913`, `:923`, `:936-937`.
  `auditd_send_unicast_skb` does the same at `audit.c:744-766` (snapshot, unlock,
  unicast, `auditd_reset(ac)` on `-ECONNREFUSED`).

### Why it is a bug

Address identity is only a valid generation token while the object cannot be freed and
reallocated. Here nothing keeps the snapshot alive: after unregister/replace, the old
connection is freed after an RCU grace period (milliseconds), and a subsequent
`kzalloc_obj` in `auditd_set` can reuse the same slab slot for a **different** auditd
(different pid/portid). A stale `auditd_reset(old_addr)` arriving after that
registration then compares equal against the new connection and **disconnects the new,
healthy auditd**, also draining the retry queue into the hold queue (`audit.c:712-715`).
The window is realistic because the snapshot holder can be blocked in `netlink_unicast`
for ~100 ms while several register/unregister cycles (each requiring only the old
auditd to unregister itself or exit, then a new auditd to register after a grace period)
complete on another CPU.

### Proof sketch (QEMU guest, statistical)

Loop: auditd-A registers, its socket is filled/not read so kauditd blocks in unicast;
A unregisters (`AUDIT_SET` pid=0) and exits; after >RCU-grace delay auditd-B registers;
A's blocked send then fails and the stale reset runs. Success criterion: `AUDIT_GET`
shows `pid=0` for B shortly after B registered, with B's socket still open and no send
failure addressed to B. Slab reuse is probabilistic, so this needs many iterations and
is scored accordingly (feasibility 2/5).

### Fix sketch

Give `auditd_connection` a refcount taken by snapshot holders (kauditd thread,
`auditd_send_unicast_skb`), or make `auditd_reset` validate a copied identity
(pid + portid + net) against the current connection under `auditd_conn_lock` instead of
comparing a bare, possibly dangling address.

---

## F4 — `audit_sig_*` identity triple is stored/read without any snapshot or lock

**Overall 2/5** (severity 2, proof feasibility 4 via KCSAN, mergeability unknown — dup UNVERIFIED).

### Evidence (re-read)

- Globals: `kernel/audit.c:137-139` (`audit_sig_uid`, `audit_sig_pid`, `audit_sig_lsm`).
- Writer (any task signalling auditd): `kernel/audit.c:2770-2776`
  (`audit_signal_info`) stores pid, then uid, then the whole `struct lsm_prop` via
  `security_current_getlsmprop_subj(&audit_sig_lsm)` — three separate, unlocked stores.
- Reader (`AUDIT_SIGNAL_INFO`, requires `CAP_AUDIT_CONTROL`):
  `kernel/audit.c:1521-1536` reads `lsmprop_is_set`, converts the *global* `lsm_prop` to a
  secctx, then reads `audit_sig_uid` and `audit_sig_pid` and `memcpy`s
  `lsmctx.len` bytes — with no lock and no consistent snapshot.

### Why it is a bug

Two concurrent signallers (e.g. two processes sending `SIGUSR1`/`SIGTERM` to auditd)
race with each other and with the reader: the reply can pair one sender's pid with
another's uid/secctx (forensic misattribution of who shut down auditing), and the
secctx conversion can pair a context pointer from one sender with a length from another
(`struct lsm_prop` sub-structs carry pointer+length pairs), over-reading into the reply
sent to auditd. This is also a textbook KCSAN data race (unsynchronized multi-word store
sequence vs. read sequence).

### Proof sketch (QEMU guest, KCSAN kernel)

Guest root spawns two signaller threads with different uids looping
`kill(auditd_tgid, SIGUSR1)`, while the test auditd loops `AUDIT_SIGNAL_INFO` netlink
requests. KCSAN reports races between `audit.c:2770-2776` and `audit.c:1521-1536`
without needing to win the consistency race; without KCSAN, mismatched pid/uid pairs in
replies are the observable.

### Fix sketch

Build a *local* `lsm_prop` + uid/pid snapshot in `audit_signal_info` (LSM hooks may
sleep, so keep them outside the lock), publish under a small spinlock; in the
`AUDIT_SIGNAL_INFO` handler, copy the triple under the same lock and operate on the copy.

---

## F5 — `AUDIT_SET` backlog-wait-time validation uses header-inclusive length; truncated messages accepted

**Overall 2/5** (severity 1, proof feasibility 5, mergeability unknown — dup UNVERIFIED).

### Evidence (re-read)

- `kernel/audit.c:1273` — `data_len = nlmsg_len(nlh)` (payload length, header excluded).
- `kernel/audit.c:1296-1298` — `struct audit_status s` is zero-filled, then
  `memcpy(&s, data, min_t(size_t, sizeof(s), data_len))`.
- `kernel/audit.c:1382-1387` — the only length guard for this field:
  `if (sizeof(s) > (size_t)nlh->nlmsg_len) return -EINVAL;` — `nlmsg_len` **includes**
  the 16-byte netlink header, while `sizeof(s)` (`struct audit_status`,
  `include/uapi/linux/audit.h:473-490`) is 44 bytes of payload.
- `backlog_wait_time` sits at offset 36 in `struct audit_status`
  (`include/uapi/linux/audit.h:486`).

### Why it is a bug

The guard rejects only when `44 > data_len + 16`, i.e. `data_len < 28`. A payload of
28–43 bytes therefore passes the very check meant to ensure the field is present:
for `data_len ≤ 36` the value is silently taken as the zero-filled remainder (sets
`audit_backlog_wait_time = 0` via `audit.c:1387`); for 37–39 bytes a truncated
little-endian prefix is interpreted as the full field. Shorter-than-a-field messages
should be `-EINVAL` (compare the correct `data_len < sizeof(...)` guards for
`AUDIT_SET_FEATURE` at `audit.c:1411-1412` and `AUDIT_ADD_RULE` at `audit.c:1454-1455`).

### Proof sketch (QEMU guest, deterministic)

As guest root (the handler requires `CAP_AUDIT_CONTROL` in the initial pid namespace,
`audit.c:1107-1113`): send `AUDIT_SET` with `mask = AUDIT_STATUS_BACKLOG_WAIT_TIME` and a
28-byte payload. Buggy kernel: success (`ACK` with 0 / no error) and `AUDIT_GET` then
reports `backlog_wait_time = 0`. Fixed kernel: `-EINVAL`, value unchanged. (No privilege
gain is claimed — a fully-privileged caller can set 0 legitimately — hence severity 1;
this is a correctness/robustness fix, ideally `data_len < sizeof(s)`.)

---

## Examined and rejected (no finding reported)

- **`audit_unpack_string` / rule-data parsing** (`auditfilter.c:127-150`, `:480-652`):
  string lengths are checked against `remain` (derived from the real payload size) and
  `PATH_MAX` before any `memcpy`; field counts are capped at `AUDIT_MAX_FIELDS`
  (`auditfilter.c:300`); `buflen` accumulation cannot overflow at these bounds.
  `AUDIT_MAKE_EQUIV` (`audit.c:1480-1518`) bounds both sizes by `remain` before unpacking.
- **Generic AUDIT_SET/TTY short-message zero-fill** (`audit.c:1298`, `:1562`): the
  `min_t` + zero-fill pattern is an intentional legacy-compat design (see comment);
  only the backlog-wait-time field has an *explicit* presence guard that is wrong (F5).
- **`audit_log_n_hex` / `audit_log_n_string` expansion** (`audit.c:2081-2153`):
  overflow-checked lengths (`check_shl_overflow` `:2096`, `check_add_overflow` `:2136`)
  and `audit_expand` returns total tailroom (`:1991-2005`); no reachable overflow with
  real caller lengths (netlink payloads, `PATH_MAX` strings, sockaddrs).
- **kauditd skb refcounting** (`audit.c:785-837`): `skb_get` before each
  `netlink_unicast` attempt matches netlink's consume-exactly-one-reference semantics on
  every path (verified against `net/netlink/af_netlink.c` read-only); error-hook
  ownership (queue-or-drop) is balanced. No leak/double-free found.
- **Backlog accounting across queues**: `audit_log_start` (`audit.c:1936-1937`) and the
  `AUDIT_GET` backlog figure (`audit.c:1287`) count only `audit_queue`, while retry/hold
  queues are each capped at the same limit (`audit.c:634-646`, `:668-670`) — up to ~3×
  the nominal limit in flight, but still bounded per queue. Treated as design ambiguity,
  not a bug (contrast F2, which is a liveness defect independent of accounting).
- **`audit_enabled` / `audit_ever_enabled` plain accesses** (`audit.c:76-77` writes under
  the serialized control path `audit_receive:1615`/`audit_do_config_change:444-467`;
  lockless readers throughout): single aligned-word flag idiom, writers serialized;
  no multi-field inconsistency. Not reported (at most a `READ_ONCE`/`WRITE_ONCE`
  hardening note; KCSAN may flag it, so it is mentioned here for completeness).
- **Tree chunk lifetime** (`audit_tree.c:243-261` RCU lookup + inc, `:295-325`
  `replace_chunk`, `:1025-1087` evict/freeing-mark): hash removal under `hash_lock`,
  mark-held chunk ref dropped via RCU (`audit_mark_put_chunk`), owner tree refs held per
  chunk — the choreography is consistent; no concrete tree/chunk UAF was found beyond
  the exe-rule backpointer in F1 (which is a *rule*, not a chunk, lifetime problem).
- **Watch parent/rule lifetime** (`audit_watch.c:245-348`, `:453-471`): list mutations
  are under `audit_filter_mutex` with unlink-before-free and mark refs held across
  `fsnotify_destroy_mark`; the cursor-list tricks in `audit_trim_trees` /
  `audit_tag_tree` (`audit_tree.c:690-984`) were traced including the
  `list_move(&cursor, &tree->list)` interleavings with concurrent eviction and found
  to preserve the traversal. No concrete defect isolated.

## Bottom line

Five candidate defects, all **UNVERIFIED for duplication** because lore/PatchWork/syzbot
were unreachable (HTTP 402 / Anubis bot-wall / oversize response) on 2026-12-15.
Strongest: F1 (exe-mark UAF, 3/5) and F2 (stranded retry queue, 3/5). F5 is trivially
provable but low-impact; F3/F4 are real-but-hard-to-prove races. Re-run the duplicate
gate from an unblocked session before submitting any of them; drop dupes on sight.
