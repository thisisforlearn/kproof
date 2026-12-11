# tty layer + char devices — broad hunt

Date: 2026-12-11
Tree: `D:\bugs-in-linux\linux`, HEAD `36727e33d` ("myri10ge: fix arm64 build error", 2026-12-07)
Read in full: `drivers/tty/n_tty.c`, `drivers/tty/tty_io.c`, `drivers/tty/tty_ioctl.c`,
`drivers/tty/pty.c`, plus the directly implicated whole functions in
`drivers/tty/tty_jobctrl.c`, `drivers/tty/tty_ldisc.c`, `drivers/tty/tty_buffer.c`.
No kernel code modified, built, or run (per task permissions). Findings below are
code-inspection results with guest-trigger sketches; the PARMRK candidate was
additionally reproduced with a small executable model of the accounting loop
(see candidate 1). Threat model is stated per candidate: unprivileged pty
owner where reachable, otherwise stated honestly.

## Summary

| # | Candidate | Area | Unpriv trigger | Mergeability (1-5) |
|---|-----------|------|----------------|--------------------|
| 1 | PARMRK expansion breaks canonical-overflow ring invariant (`read_cnt > 4096`, oldest chars overwritten) | `n_tty.c` | Yes — own pty master/slave | 3 |
| 2 | `tty_pgrp` pid ref leaked (N-1 refs) per hangup in `tty_signal_session_leader()` | `tty_jobctrl.c` / hangup | Yes — own pty session with ≥2 thread-group leaders | 5 |
| 3 | `n_tty_receive_buf_closing()` does not advance `cp` for flagged chars (byte re-processed as next char) | `n_tty.c` closing path | No (serial flagged input only) | 4 |
| 4 | `__tty_hangup()` leaks redirected-console `struct file` on concurrent-hangup early return | `tty_io.c` hangup | No — needs `TIOCCONS` (root) setup + race | 4 |

---

## 1. PARMRK expansion corrupts the canonical ring buffer at the 4095/4096 boundary

**Mergeability: 3/5. Robustness/data-integrity. Unprivileged (pty owner).**

### Evidence

Room accounting in `n_tty_receive_buf_common()` (`drivers/tty/n_tty.c:1694-1715`):

```c
room = N_TTY_BUF_SIZE - (ldata->read_head - tail);
if (I_PARMRK(tty))
        room = DIV_ROUND_UP(room, 3);
room--;
if (room <= 0) {
        overflow = ldata->icanon && ldata->canon_head == tail;
        if (overflow && room < 0)
                ldata->read_head--;          /* "erase" last processed char */
        room = overflow;                     /* room = 1 input char */
        ...
}
n = min_t(size_t, count, room);
...
/* ignore parity errors if handling overflow */
if (!overflow || !fp || *fp != TTY_PARITY)
        __receive_buf(tty, cp, fp, n);
```

The overflow mechanism (upstream 2015, commit `fb5ef9e7da39`
"n_tty: Fix read buffer overwrite when no newline") assumes each processed
input char moves `read_head` by **at most 1**: excess chars are processed,
then the next iteration's `read_head--` erases the stored char, so the ring
never exceeds 4096 entries and erase/kill/newline still work at a full buffer.

That assumption is false for PARMRK-expanding inputs, which store 2–3 bytes
per input byte, unconditionally and without a room check:

- literal `'\377'` is doubled: `n_tty.c:1380-1382` (special path) and
  `n_tty.c:1415-1417` (normal path): `put_tty_queue(c)` twice.
- `n_tty_receive_break()` (`n_tty.c:1123-1127`) queues `'\377','\0','\0'`.
- `n_tty_receive_parity_error()` (`n_tty.c:1171-1174`) queues 3 bytes
  (this one *is* dropped on overflow by the `*fp != TTY_PARITY` guard, but
  only because `room` is clamped to 1 per iteration; `TTY_BREAK` is not
  dropped, and normal `'\377'` is not flagged at all).

With `read_head - read_tail == 4095` and no newline yet (`canon_head ==
read_tail`, so `overflow=1`):

- iteration 1: physical room 1 → PARMRK room `ceil(1/3)=1` → `room--` = 0 →
  overflow, `room<0` false, process 1 char. `'\377'` stores 2 bytes:
  slots 4095 and **slot 0 (= `MASK(read_tail)`, the oldest unread char)**.
  `read_head` is now `read_tail + 4097` — the ring invariant
  `read_cnt <= N_TTY_BUF_SIZE` is broken.
- iteration 2 (`'\n'`): room is negative, `read_head--` only undoes one of
  the two stores, newline stored at slot 0 overwriting the second `'\377'`,
  `canon_head = read_tail + 4097`.

Each additional `'\377'` while full nets `read_head` +1 (one `read_head--`,
two stores), overwriting successive oldest unread chars at slots
0, 1, 2, … So a master-side flood of `0xFF` at a full canonical line
destroys an attacker-chosen prefix of its own line (own-pty data integrity;
no OOB write — all indexing is `MASK()`ed, verified in `put_tty_queue()`
`n_tty.c:295-299`).

### Guest C trigger sketch (deterministic, unprivileged)

```c
int m = open("/dev/ptmx", O_RDWR); grantpt(m); unlockpt(m);
int s = open(ptsname(m), O_RDWR);
struct termios t; tcgetattr(s, &t);
t.c_iflag |= PARMRK; t.c_iflag &= ~IXON;
t.c_lflag &= ~ECHO;                 /* keep ICANON on */
tcsetattr(s, TCSANOW, &t);

char line[4095]; memset(line, 'A', sizeof(line));
write(m, line, sizeof(line));       /* fill canon line, no newline */
usleep(50000);                      /* let flip work drain to ldisc */
write(m, "\xff\n", 2);              /* doubling char at the boundary */

char buf[8192];
ssize_t n1 = read(s, buf, sizeof(buf));   /* observe */
/* second read if any (poll for POLLIN first) */
```

### Signature (actual vs expected)

Expected: excess input discarded/beeped per canonical-overflow semantics;
the line terminates as 4095×`'A'` + `'\n'` (4096 bytes incl. terminator).

Actual (confirmed with an executable model of the loop above:
after `0xFF`, `head=4097, slot0=0xFF`; after `'\n'`, `slot0='\n'`):

- 1st read returns just `"\n"` (the EOL flag lands on slot 0, so
  `canon_copy_from_read_buf()` copies 1 byte);
- 2nd read then returns the remaining ~4095 bytes (`4094×'A' + 0xFF + '\n'`)
  as a spurious second line;
- the original first `'A'` is lost (overwritten), and `TIOCINQ` accounting
  (`inq_canon()`, `n_tty.c:2460-2477`) counts a >4096 "line".

### Fix sketch

In the overflow branch, drop input that would expand under PARMRK the same
way parity errors are already dropped, i.e. in
`n_tty_receive_buf_common()` extend the guard around `__receive_buf()`:
when `overflow && I_PARMRK(tty)` and the char is a normal (unflagged)
`'\377'` that is not a special char (not in `ldata->char_map`, so a custom
`VEOF='\377'` still works), or `*fp == TTY_BREAK`, skip storing it (still
account it in `rcvd`, as the parity path does). Erase/kill/signal/newline
chars store ≤1 byte and keep the current processing. Discussion-worthy
point for the maintainer: whether an excess `'\377'` should instead be
stored singly — dropping is consistent with "excess input is discarded"
and with the existing parity treatment, and keeps `read_cnt <= 4096`.

### Benefit

Restores the ring invariant the 2015 fix established; canonical input can
no longer be silently mangled past the documented 4096 truncation point.
Pure robustness/data-integrity; no privilege boundary crossed (own pty).

### Duplicate check

GitHub commit search (torvalds/linux): the only PARMRK-overflow commit is
the 2015 `fb5ef9e7da39` that introduced the current mechanism (its message
explicitly tables PARMRK room values but assumes ≤1 stored byte per input
char). Upstream `master` `n_tty.c` (raw fetch, 2026-12-11) has identical
room/overflow code — not fixed there. lore.kernel.org and the integrated
web search were unavailable during this hunt (Anubis bot wall / HTTP 402),
so a lore-only posting cannot be ruled out; no fixing commit exists in
torvalds/linux history per commit search.

---

## 2. `tty_signal_session_leader()` leaks one pid reference per extra session leader on every hangup

**Mergeability: 5/5. Memory leak (unprivileged DoS-by-leak).**

### Evidence

`drivers/tty/tty_jobctrl.c:196-239`. Inside the per-task loop:

```c
spin_lock(&tty->ctrl.lock);
tty_pgrp = get_pid(tty->ctrl.pgrp);                 /* line 222 */
if (tty->ctrl.pgrp)
        p->signal->tty_old_pgrp = get_pid(tty->ctrl.pgrp);
spin_unlock(&tty->ctrl.lock);
```

`tty_pgrp` is a single local, overwritten on **every** thread-group-leader
iteration (`p->signal->leader`) with no `put_pid()` of the previous value.
Only the final value is released after the loop (`tty_jobctrl.c:232-236`).
The per-process `tty_old_pgrp` assignment is a separate, correctly-accounted
`get_pid()` — the leak is specifically the local.

`do_each_pid_task(session, PIDTYPE_SID, p)` iterates all tasks in the
session; every forked process is a thread-group leader with
`signal->tty == tty` inherited. So a session with L leaders leaks L−1
references to the foreground-pgrp `struct pid` on each hangup.

Callers are hangup paths reachable from an unprivileged pty owner:
`pty_close()` on the master calls `tty_vhangup(slave)`
(`drivers/tty/pty.c:77`) → `__tty_hangup()` → `tty_signal_session_leader()`
(`drivers/tty/tty_io.c:616`).

### Guest C trigger sketch (deterministic, unprivileged)

```c
/* repeat N times to make the leak measurable (kmemleak / slabinfo "pid") */
int m = open("/dev/ptmx", O_RDWR); grantpt(m); unlockpt(m);
pid_t a = fork();
if (a == 0) {
    setsid();
    close(m);                              /* so parent's close is final */
    int s = open(ptsname_slave, O_RDWR);   /* becomes controlling tty */
    signal(SIGHUP, SIG_IGN);
    fork(); fork();                        /* B, C: same session, same ctty */
    pause();
}
usleep(100000);                            /* children up, ctty set */
/* optionally: tcsetpgrp so ctrl.pgrp != NULL (set by proc_set_tty) */
close(m);          /* pty_close -> tty_vhangup(slave) -> hangup loop: 2 leaked pid refs */
kill(-session_of_a, SIGKILL); waitpid...
```

### Signature

No crash. Each iteration leaks (leaders−1) × `struct pid` (~224 B, `pid`
kmalloc cache) that can never be freed — pid numbers are not reusable while
the leaked ref survives, so a loop also slowly exhausts the pid space.
Visible via kmemleak at boot-scan or `slabinfo` growth across iterations.

### Fix sketch

Trivial and semantics-preserving — release the previous snapshot before
overwriting:

```c
spin_lock(&tty->ctrl.lock);
put_pid(tty_pgrp);
tty_pgrp = get_pid(tty->ctrl.pgrp);
```

(`put_pid()` under `ctrl.lock` already happens in `__proc_set_tty()`,
`tty_jobctrl.c:107-108`, so this matches existing practice. Alternatively
fetch `tty_pgrp` once after the loop via `tty_get_pgrp()` and keep only the
`tty_old_pgrp` assignment inside — but that changes the snapshot point
relative to concurrent `TIOCSPGRP`, so put-before-overwrite is safer.)

### Benefit

Closes an unprivileged, repeatable kernel-memory/pid leak on a common path
(terminal hangup). Same class as the 2023 in-file fix
`11e7f27b7975` "tty: tty_jobctrl: fix pid memleak in disassociate_ctty()" —
but this one is deterministic (no race needed), just ≥2 leaders in session.

### Duplicate check

Commit search (torvalds/linux) for `tty_signal_session_leader` /
pid-memleak-in-hangup returns only the 2023 `disassociate_ctty()` race fix
and older ctty-race work — nothing touching the `tty_pgrp` local overwrite.
Upstream `master` `tty_jobctrl.c` (raw fetch) still contains the identical
overwrite. lore search unavailable (see candidate 1 note).

---

## 3. `n_tty_receive_buf_closing()` fails to advance `cp` for flagged bytes

**Mergeability: 4/5. Robustness (serial only — does not fire via pty).**

### Evidence

`drivers/tty/n_tty.c:1533-1545`:

```c
while (count--) {
        if (fp)
                flag = *fp++;
        if (likely(flag == TTY_NORMAL))
                n_tty_receive_char_closing(tty, *cp++, lookahead_done);
}
```

On a flagged (`TTY_BREAK`/`TTY_PARITY`/`TTY_FRAME`) byte, `cp` is **not**
advanced (and the byte is silently dropped — dropping in closing mode is
arguably intended; not advancing is not). The *next* iteration therefore
re-examines the same byte with the next byte's flag. Every sibling loop
advances unconditionally: `n_tty_receive_buf_standard()` (`n_tty.c:1555`,
`c = *cp++` before flag dispatch), `n_tty_receive_buf_raw()`
(`n_tty.c:1526-1529`, `*cp++` in both branches),
`n_tty_lookahead_flow_ctrl()` (`n_tty.c:1488-1494`, `cp++` outside the if).

Concretely: bytes `[0x13 (TTY_PARITY), 'A' (TTY_NORMAL)]` while
`tty->closing` (set by `tty_port_close()`, `tty_port.c:665`, while waiting
`closing_wait`) and output stopped with `IXON|IXANY`: iteration 2 processes
`0x13` as if normal → `n_tty_receive_char_closing()` →
`n_tty_receive_char_flow_ctrl()` consumes it as START and calls
`start_tty()` — output restarts during close — and `'A'` is never examined.
No OOB: `cp` increments at most `count` times and stays within the buffer;
impact is a spurious start plus a dropped/mis-scanned byte in the closing
scan. Note the 2024 lookahead-offset fix `b19ab7ee2c4c` corrected cp/fp
offsets *between* the lookahead and non-lookahead segments of this same
function, but not the within-loop flagged advance.

### Trigger sketch / signature

Not reachable via `/dev/ptmx`: pty flip insertion always writes
`TTY_NORMAL` flags (`tty_insert_flip_string_and_push_buffer()`,
`tty_buffer.c:558-573`), so a guest pty test cannot fire it. Verification
needs a real/virtual serial path that delivers flagged bytes (parity/
framing/break) while the port is closing — e.g. a 8250 in loopback with
error injection during the `closing_wait` window of a close, or a test
ldisc harness calling `receive_buf` with a flags array. Signature:
`start_tty()` effect (transmission resumes) triggered by a parity-errored
0x13 during close; the following normal byte skipped by the scan.

### Fix sketch

One line, preserving the "drop flagged bytes while closing" intent:

```c
u8 c = *cp++;
if (likely(flag == TTY_NORMAL))
        n_tty_receive_char_closing(tty, c, lookahead_done);
```

### Benefit

Correct byte/flag pairing in the closing scan; removes a spurious
flow-control restart during port close. Low severity; flagged as
serial-only so it is not oversold as a pty bug.

### Duplicate check

Upstream `master` `n_tty.c` (raw fetch) has the identical loop. Commit
search finds the 2024 lookahead-offset fix (`b19ab7ee2c4c`, fixes
`6bb6fa6908eb`) and the 2015 closing-echo crash fix (`e144c58cad66`), neither
of which touches the flagged advance. lore search unavailable (above).

---

## 4. `__tty_hangup()` leaks the redirected-console file on the already-hung-up early return

**Mergeability: 4/5 (fix) / low priority. Refcount leak, root-assisted race.**

### Evidence

`drivers/tty/tty_io.c:568-586` vs `:656-657`:

```c
f = tty_release_redirect(tty);        /* takes ownership of redirect file ref */
tty_lock(tty);
if (test_bit(TTY_HUPPED, &tty->flags)) {
        tty_unlock(tty);
        return;                       /* f never fput()ed */
}
...
if (f)
        fput(f);                      /* normal path, line 656 */
```

Race: thread A removes the redirect (`f != NULL`) but is preempted before
`tty_lock(tty)`; thread B's hangup (getting `NULL` from
`tty_release_redirect()`) wins the lock, completes the hangup and sets
`TTY_HUPPED`; A then locks, sees `TTY_HUPPED`, returns — leaking A's
`struct file` reference (and everything it pins).

### Trigger sketch / signature

Prereq (root): `TIOCCONS` a tty as console redirect (`tioccons()`,
`tty_io.c:2355-2385`, `CAP_SYS_ADMIN`). Then concurrently hammer hangups
on that tty (root `TIOCVHANGUP` ioctls from several threads, or scheduled
`tty_hangup()` work racing `tty_vhangup()`). Signature: one leaked
`struct file` per lost race (kmemleak). Honest threat model: setup needs
root and the window is the gap between `tty_release_redirect()` and
`tty_lock()`; unprivileged triggering is not claimed.

### Fix sketch

```c
if (test_bit(TTY_HUPPED, &tty->flags)) {
        tty_unlock(tty);
        if (f)
                fput(f);
        return;
}
```

### Benefit

Closes a real (if narrow) refcount leak in the hangup path. Trivial,
obviously-correct fix.

### Duplicate check

Upstream `master` `tty_io.c` (raw fetch) has the identical
early-return-without-`fput` shape. No commit found by search touching
`tty_release_redirect` + `TTY_HUPPED` early return. lore search unavailable.

---

## Checked and ruled out (not candidates)

- **TIOCSTI restrictions — no bypass found.** `tiocsti()` (`tty_io.c:2247-2269`)
  returns `-EIO` unless `tty_legacy_tiocsti` **or** `CAP_SYS_ADMIN`, and
  `-EPERM` unless `current->signal->tty == tty` (the file's tty, with no
  master→slave translation) or `CAP_SYS_ADMIN`. All entry paths funnel here:
  `tty_ioctl()` handles `TIOCSTI` before driver/ldisc ioctls
  (`tty_io.c:2695-2696`), compat goes through the same function with
  `compat_ptr` (`tty_io.c:2874,2932`), hung-up files get
  `hung_up_tty_ioctl()` (`tty_io.c:434-438`). Calling it on a pty *master*
  fd while the slave is the caller's ctty fails the pointer comparison
  (fail-closed); writing to the master fd directly is the legitimate pty
  function, not an escalation. `CONFIG_LEGACY_TIOCSTI` defaults to `y` in
  this tree's Kconfig (`drivers/tty/Kconfig:147-149`), but the own-ctty
  check still applies when it is `y`. Per instructions, not reported as a
  finding.
- **`TIOCSCTTY` arg validation — fail-safe.** Stealing another session's
  tty requires `arg == 1 && capable(CAP_SYS_ADMIN)` (`tty_jobctrl.c:390`);
  any other nonzero arg simply doesn't steal. `FMODE_READ` requirement
  (`tty_jobctrl.c:402-405`) prevents write-only fd holders from acquiring
  ctty privileges. No change needed.
- **`TIOCGWINSZ`/`TIOCSWINSZ` — consistent locking.** Both go through
  `real_tty` (slave for pty masters, `tty_io.c:2647-2653,2697-2700`);
  `tiocgwinsz()` takes the slave's `winsize_mutex`, and `pty_resize()`
  (reached via the slave's ops) takes that same mutex before updating both
  structs (`pty.c:279-305`). The apparent master/slave mutex mismatch
  dissolves under the `real_tty` translation. Winsize fields are `u16`
  copies; no validation-driven memory issue in core/pty paths.
- **`pty_set_pktmode()` unlocked `pktstatus` clear — deliberate.**
  Clearing `tty->link->ctrl.pktstatus` under the master's `ctrl.lock`
  (rather than the slave's) looks like a locking bug, but commit
  `2622d73e51ac` ("pty: Fix packet mode setting race", 2014) deliberately
  chose clear-then-publish (`smp_mb()` before setting `packet=true`) to
  avoid lock nesting, accepting that producers won't write status until
  `packet` is observable. Not re-reported; residual reader-side races are
  the documented trade-off of that fix.
- **`canon_copy_from_read_buf()` wrap arithmetic — correct.**
  `n = eol - tail; if (n > N_TTY_BUF_SIZE) n += N_TTY_BUF_SIZE;`
  (`n_tty.c:2019-2021`) relies on unsigned `size_t` wraparound to recover
  the distance across the ring boundary; traced for found/not-found ×
  wrap/no-wrap cases (including user-buffer-shorter-than-line) and the
  result is the correct logical distance in `[0, 4096]`. Fragile-looking,
  but sound.
- **`pty_resize()` winsize divergence** — see TIOCGWINSZ above; single
  canonical (slave) mutex after `real_tty` translation. Ruled out.
- **Orphan UTF-8 continuation at line start cannot be erased/killed**
  (`eraser()`, `n_tty.c:963-971` breaks before consuming a leading
  continuation byte). Real but cosmetic terminal behaviour; killing the
  line with `'\n'` still works. Not carried as a candidate.

## Duplicate-check method and limits

`lore.kernel.org` returned an Anubis bot wall and the integrated web
search returned HTTP 402 during this hunt, so a direct lore-thread search
was not possible; this is recorded rather than papered over. Substitute
checks performed: (1) GitHub commit search over torvalds/linux for each
candidate's symbols/terms (results quoted per candidate), including the
adjacent historical fixes `fb5ef9e7da39` (2015 PARMRK overflow),
`2622d73e51ac` (2014 packet-mode race), `b19ab7ee2c4c` (2024 lookahead
offsets), `11e7f27b7975` (2023 pid memleak in `disassociate_ctty`);
(2) raw-file comparison against torvalds/linux `master` — all four
candidate code patterns are present verbatim upstream, i.e. none is fixed
in `master` as of the fetch. A lore-only, unmerged/in-flight patch remains
possible and should be re-checked before posting.
