# char core hunt — mem / random / misc / hw_random core (2026-12-15)

Scope (exclusive): `drivers/char/misc.c`, `drivers/char/random.c`,
`drivers/char/hw_random/core.c`, and /dev/mem. Kernel READ-ONLY at
`D:\bugs-in-linux\linux`, HEAD `36727e33dc6a7655d52370afb22696a0b418d70c`
(2026-12-07, shallow snapshot). No kernel files modified; scratch was
under `artifacts\tmp-w7-char\` and removed afterwards.

## Scope corrections found on re-read

- `drivers/char/mem.c` **does not exist in this tree**: /dev/mem lives in
  `mm/char-mem.c` (`mem_fops` at mm/char-mem.c:632-643, `memory_open`
  device table at mm/char-mem.c:686-706). All /dev/mem findings below
  cite that file.
- **/dev/kmem is absent**: the minor table (mm/char-mem.c:686-706) has
  minors 1=mem, 3=null, 4=port, 5=zero, 7=full, 8=random, 9=urandom,
  11=kmsg — no kmem entry. Nothing to hunt there.
- The prompt's "RNDZAPOOL" is `RNDZAPENTCNT`/`RNDCLEARPOOL`
  (drivers/char/random.c:1532-1537): documented no-ops returning 0 for
  CAP_SYS_ADMIN by design ("No longer has any effect"). Not a bug.

## HARD GATE — duplicate search (recorded 2026-12-15)

| Source | Method | Result |
|---|---|---|
| syzbot upstream | Downloaded full open-bugs list from `https://syzkaller.appspot.com/upstream` (1,417 bug titles parsed) and searched titles for misc/random/hwrng/`/dev/mem`/entropy/rng/mem_open | **0 hits** — no open syzbot bug matches any candidate below |
| lore.kernel.org | webfetch + curl of `https://lore.kernel.org/all/?q=RNDADDENTROPY` etc. | **Blocked**: Anubis bot-wall page returned for both tools |
| patchwork.kernel.org | webfetch + curl of search and `/api/1.3/patches/?q=RNDADDENTROPY` | **Blocked**: same Anubis bot-wall |
| websearch tool | 4 queries (RNDADDENTROPY len, misc_open UAF, /dev/mem overflow, hwrng data_read clamp) | **Blocked**: HTTP 402 on every query |

**Gate verdict: UNVERIFIED for lore/PatchWork for every candidate.**
Per instructions these are recorded, not dropped, but each candidate
must be re-checked on lore/PatchWork by a human/browser session before
submitting. In-tree check: none of the four defects is fixed at HEAD
above (verified by re-reading each site, quoted below), and the shallow
snapshot contains no fix commit for these files.

Scoring: /5 overall, weighing realness, mergeability (maintainer
interest), and QEMU proof feasibility.

---

## F1. RNDADDENTROPY: negative `buf_size` is not validated (drivers/char/random.c:1518-1528) — 3/5

### Re-read confirmation

```c
1514: if (get_user(ent_count, p++))          // entropy_count
1516: if (ent_count < 0) return -EINVAL;     // checked
1518: if (get_user(len, p++))                // buf_size = len
1520: ret = import_ubuf(ITER_SOURCE, p, len, &iter);   // len<0 NOT checked
1523: ret = write_pool_user(&iter);          // mixes into pool first
1527: if (unlikely(ret != len)) return -EFAULT;
1529: credit_init_bits(ent_count);
```

`len` is `int` (random.c:1510; uapi `struct rand_pool_info.buf_size`,
include/uapi/linux/random.h:41-45). A negative `len` converts to a huge
`size_t` at the `import_ubuf(..., size_t len, ...)` call (random.c:1520).
`import_ubuf` (lib/iov_iter.c:1465-1474) clamps to `MAX_RW_COUNT` and
only checks `access_ok`, so the kernel then runs `write_pool_user`
(random.c:1415-1441), mixing up to `MAX_RW_COUNT` bytes from the user
buffer into the input pool, **before** the `ret != len` check at
random.c:1527 finally fails with `-EFAULT` (positive `ret` vs negative
`len`). Net observable defects vs the `ent_count` handling two lines up:

1. Wrong errno: `-EFAULT` instead of `-EINVAL` for a malformed argument.
2. Unbounded work + pool mixing on an invalid argument: with a large
   valid user mapping, up to ~2 GiB is copied and hashed into the pool
   on a call that is rejected. (Mixing itself is uncredited/harmless;
   the defect is missing validation before the data transfer.)
3. Secondary consistency issue in the same block: `len == 0` with
   `ent_count > 0` passes `ret(0) == len(0)` and credits
   `credit_init_bits(ent_count)` having added zero bytes (random.c:1529).
   This is **not** counted as a security bug here — CAP_SYS_ADMIN can
   already credit arbitrary bits via `RNDADDTOENTCNT`
   (random.c:1498-1506) — but a `len <= 0` validation makes the ioctl
   self-consistent.

### Trigger (root in guest; CAP_SYS_ADMIN required, random.c:1512)

```c
int fd = open("/dev/urandom", O_RDWR);
struct { int entropy_count; int buf_size; unsigned char buf[8192]; } a
    = { 256, -1, {1} };
ioctl(fd, RNDADDENTROPY, &a);   /* want: -1/EINVAL, no copy
                                   actual: mixes 8192 B, then -1/EFAULT */
```

### Fix sketch

One line after random.c:1518, mirroring random.c:1516-1517:
`if (len < 0) return -EINVAL;` (optionally `len <= 0`).

### Score: 3/5

Real validation asymmetry with a trivial, low-risk fix (−1 line).
Proof is a 10-line root program in QEMU showing errno `-EFAULT` vs
`-EINVAL` and (optionally, with timing/a large mapping) the copy
proceeding. Deductions: CAP_SYS_ADMIN-only, so impact is robustness /
API correctness, not privilege boundary; lore/PatchWork duplicate
status UNVERIFIED (bot-walled, see gate).

---

## F2. /dev/mem memory_lseek: signed overflow in SEEK_CUR (mm/char-mem.c:582) — 3/5

### Re-read confirmation

```c
575: static loff_t memory_lseek(struct file *file, loff_t offset, int orig)
581: case SEEK_CUR:
582:     offset += file->f_pos;          /* both loff_t (signed): UB on overflow */
583:     fallthrough;
584: case SEEK_SET:
586:     if ((unsigned long long)offset >= -MAX_ERRNO) { ret = -EOVERFLOW; ... }
590:     file->f_pos = offset;
```

`memory_lseek` is the `.llseek` for both `mem_fops`
(mm/char-mem.c:633) and `port_fops` (mm/char-mem.c:657). The guard at
line 586 runs **after** the signed addition at line 582, so the addition
itself can overflow signed `loff_t` (undefined behaviour; UBSAN
"signed integer overflow" report) before any check. Reachable values:
`f_pos = LLONG_MAX` is accepted by SEEK_SET (unsigned value
0x7fff… < 2^64−4095), then a second seek with `offset = LLONG_MAX,
SEEK_CUR` overflows at line 582. (On normal builds the wrapped result
is then rejected at line 586, so this is UB/sanitizer-grade, not a
demonstrated wrap-to-valid-pointer exploit — stated honestly.)

### Trigger (root in guest; open requires CAP_SYS_RAWIO, mm/char-mem.c:605)

```c
int fd = open("/dev/mem", O_RDWR);
lseek(fd, LLONG_MAX, SEEK_SET);        /* succeeds */
lseek(fd, LLONG_MAX, SEEK_CUR);        /* UB at mm/char-mem.c:582;
                                          UBSAN: signed integer overflow */
```

### Fix sketch

Check before adding, e.g. reject if
`(f_pos > 0 && offset > LLONG_MAX - f_pos) ||
 (f_pos < 0 && offset < LLONG_MIN - f_pos)` with `-EOVERFLOW`, or do the
addition in `unsigned long long` consistent with the line-586 test
(the devices intentionally use the full unsigned range, see comment at
mm/char-mem.c:567-574).

### Score: 3/5

Defect is unambiguous UB at an exact line, fix is small and local, and
the QEMU proof is excellent (UBSAN kernel, root shell, two lseek calls,
report before/after). Deductions: /dev/mem is root-only and
semi-deprecated, so maintainer urgency will be low; duplicate status
UNVERIFIED.

---

## F3. misc_open() holds misc_mtx across driver ->open() (drivers/char/misc.c:125-165) — 2/5

### Re-read confirmation

```c
125: mutex_lock(&misc_mtx);
127: list_for_each_entry(iter, &misc_list, list) { ... fops_get(...) }
158: file->private_data = c;
161: replace_fops(file, new_fops);
162: if (file->f_op->open)
163:     err = file->f_op->open(inode, file);   /* driver open UNDER misc_mtx */
164: fail:
165: mutex_unlock(&misc_mtx);
```

Every consumer of `misc_mtx` serializes behind any misc driver's
`->open()`: other opens, `misc_register`/`misc_deregister`
(misc.c:223/286), and `/proc/misc` reads (`misc_seq_start`,
misc.c:85-89). A driver whose open sleeps (firmware load, device-init
wait, cold-plug handshake) therefore stalls **all** misc devices
system-wide — an unprivileged user who can open that device node gets
a kernel-wide misc-core DoS for the duration, and a hotplug remove
needing `misc_deregister` blocks behind it. Secondary hazard, labelled
as such: an `->open` that re-enters the misc core on the same thread
(e.g. autoloads a helper that registers another miscdevice) self-deadlocks
on the non-recursive mutex. Not claimed as observed in a named in-tree
driver; the lock-held-across-callback design flaw is the candidate.

### Trigger (needs a test misc driver, as in-tree misc_minor_kunit.c)

1. Register misc device A whose `fops.open` sleeps 30 s
   (or waits on a completion signalled only after deregister).
2. Thread 1: `open("/dev/A", O_RDONLY)` — blocks holding `misc_mtx`.
3. Thread 2: `cat /proc/misc` or `open("/dev/B")` or a second
   `misc_register()` — hangs until thread 1's open returns
   (observable: strace/cat stall, `/proc/<pid>/stack` shows
   `misc_seq_start`/`misc_open` blocked on `misc_mtx`).

### Fix sketch (non-trivial — why the score is low)

Drop `misc_mtx` before calling `->open`, which requires a lifetime pin
the core currently lacks: `misc_open` takes no reference on
`c->this_device` (misc.c:158 stores only the bare `miscdevice *` in
`private_data`). A mergeable version needs `get_device()` in
`misc_open` plus a release path — but the driver's own `->release`
replaces `misc_fops`, so the core has no hook to `put_device` on
close. That design work is likely why this survived; expect maintainer
debate. Included because the prompt explicitly targets "misc device
dynamic minor races/lifetime" and this is the concrete lifetime/locking
weakness in `misc_open`.

### Score: 2/5

Real, exact-line, triggerable with a small test driver in QEMU
(stall demonstration is easy), but the fix is a lifetime redesign with
real maintainer pushback risk, and no named in-tree driver is claimed
to deadlock today. Duplicate status UNVERIFIED.

---

## F4. hw_random core: legacy data_read() return value used unchecked (drivers/char/hw_random/core.c:232-233) — 2/5

### Re-read confirmation

```c
217: if (rng->read) {
220:     err = rng->read(rng, buffer, size, wait);
221:     if (WARN_ON_ONCE(err > 0 && err > size))
222:         err = size;                  /* new API: clamped */
224:     return err;
225: }
227: if (rng->data_present) present = rng->data_present(rng, wait); else present = 1;
232: if (present)
233:     return rng->data_read(rng, (u32 *)buffer);   /* legacy API: NOT clamped */
```

The legacy contract (include/linux/hw_random.h:28-30, 44) is that
`data_read` writes one `u32` and returns the byte count (4). Its return
value flows unchecked into `rng_dev_read` (core.c:238-314):
`data_avail = bytes_read` (core.c:271), then
`memcpy(buffer /* stack, RNG_BUFFER_SIZE */, rng_buffer + data_avail, len)`
(core.c:281, `len = min(data_avail, size)`). A legacy driver returning
more than 4 (buggy/out-of-tree) makes the core (a) copy uninitialised
`rng_buffer` heap bytes to userspace via /dev/hwrng, and (b) overflow
the stack `buffer` when the returned count exceeds `RNG_BUFFER_SIZE`
(32..128 bytes, core.c:37,241) and the user reads that much. The fill
thread has the same unchecked path via `rng_get_data` (core.c:563),
where an oversized count makes `add_hwgenerator_randomness` credit
entropy for bytes never produced (core.c:585-586). All in-tree legacy
drivers (geode, intel, ixp4xx, ks-sa, mxc-rnga, octeon, pasemi, n2)
return 4 today — this is a core-hardening asymmetry (the `.read` path
got the clamp at core.c:221-222, the obsolete path was missed), not a
claim about a named in-tree driver.

### Trigger (test hwrng driver in guest)

Register a fake legacy `hwrng` with `.data_read` returning, say, 512
while writing only 4 bytes; select it via
`/sys/class/misc/hw_random/rng_current`; then
`dd if=/dev/hwrng bs=512 count=1` → KASAN stack-buffer-overflow in
`rng_dev_read` (or heap over-read if the count is smaller than the
stack buffer but larger than 4).

### Fix sketch

Clamp the legacy return exactly like core.c:221-222, to `sizeof(u32)`:
`err = rng->data_read(...); if (err > (int)sizeof(u32)) err = sizeof(u32);`
(or `WARN_ON_ONCE` + clamp, mirroring the `.read` path).

### Score: 2/5

Genuine asymmetry with a two-line fix, but requires a buggy driver to
trip — stock QEMU virtio-rng uses `.read` and will not trigger it;
proof needs a small test module loaded in the guest (feasible, more
setup than F1/F2). Duplicate status UNVERIFIED.

---

## Investigated and rejected (not counted)

- **/dev/mem `valid_phys_addr_range` unsigned wrap**
  (mm/char-mem.c:50-53 default `addr + count <= __pa(high_memory)`;
  x86 arch/x86/mm/mmap.c:206-209 `addr + count - 1 <= …`): the sum can
  wrap for `addr` near 2^64, but the wrapped range is then walked
  page-by-page (mm/char-mem.c:118-160) with `page_is_allowed` per page
  and `xlate_dev_mem_ptr`/`memremap` failing (−EFAULT) for the huge
  first page; the wrap-to-page-0 path is not reachable because the
  first iteration faults out. No primitive demonstrated — strictly
  weaker than F2. Not submitted-worthy on its own.
- **RNDADDTOENTCNT arbitrary credit / ent_count > len·8 in
  RNDADDENTROPY**: both require CAP_SYS_ADMIN (random.c:1499-1500,
  1512-1513); an admin can already credit any amount with no data via
  RNDADDTOENTCNT. Trusted-caller semantics, by design. (The `len == 0`
  sub-case is folded into F1 as consistency only.)
- **RNDZAPENTCNT/RNDCLEARPOOL no-op** (random.c:1532-1537): intentional
  legacy behaviour after the pool rework, commented in-tree.
- **misc dynamic-minor IDA handling** (misc.c:65-82, 223-263): dynamic
  range is `MISC_DYNAMIC_MINOR+1 .. MINORMASK` (256..2^20−1 class),
  static/dynamic collisions are serialised by `misc_mtx`, and
  device-create failure frees the minor and resets dynamic minors to
  the sentinel (misc.c:256-262). No leak/race found at HEAD.
- **urandom `maxwarn` race** (random.c:1450-1465): plain `static int`
  decremented/read from concurrent `urandom_read_iter` callers while
  the crng is unready. Real data race in principle, but confined to the
  pre-ready early-boot window and benign in effect (warning count);
  too weak/old to carry a standalone patch. Mentioned for completeness.
- **hw_random `quality`/`current_quality` cross-lock reads**
  (core.c:564-566 vs 482-483): u16 field read under `reading_mutex`,
  written under `rng_mutex`; worst case is a stale quality value for
  entropy crediting of one buffer. No memory-safety impact found.

## Summary table

| # | Site | Defect | Privilege | QEMU proof | Score |
|---|---|---|---|---|---|
| F1 | drivers/char/random.c:1518-1528 | RNDADDENTROPY negative len unvalidated; import clamps to MAX_RW_COUNT, pool mixed before −EFAULT | CAP_SYS_ADMIN | root ioctl, errno check — easy | 3/5 |
| F2 | mm/char-mem.c:582 | memory_lseek SEEK_CUR signed overflow (UB) before range check | CAP_SYS_RAWIO (root) | UBSAN + 2 lseek calls — easy | 3/5 |
| F3 | drivers/char/misc.c:125-165 | misc_mtx held across driver ->open(); all misc ops/proc stall | unpriv. opener for the blocking device | needs test misc driver that sleeps in open — medium | 2/5 |
| F4 | drivers/char/hw_random/core.c:232-233 | legacy data_read() return unchecked (vs clamped .read path); heap over-read / stack overflow in rng_dev_read | needs buggy legacy hwrng driver | needs fake hwrng test module + KASAN — medium | 2/5 |

All four: **duplicate status UNVERIFIED** — syzbot open list checked
clean (0/1417 titles), lore/PatchWork bot-walled (Anubis) and websearch
402; re-check in a browser session before submitting any of them.
