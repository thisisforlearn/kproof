# perf events hunt — findings5/perf-hunt.md

- Date: 2026-12-14
- Scope (exclusive): `linux/kernel/events/core.c`, `linux/kernel/events/ring_buffer.c`,
  `linux/kernel/events/callchain.c` (read-only; no kernel files modified)
- Tree: `D:\bugs-in-linux\linux`, Makefile `VERSION=7 PATCHLEVEL=4 SUBLEVEL=0
  EXTRAVERSION=-rc6` ("Baby Opossum Posse"), HEAD `36727e33d` (shallow checkout,
  `git log -- kernel/events/...` therefore useless for history). All line numbers
  below re-read and confirmed in this tree on 2026-12-14.
- Method: manual audit of `perf_copy_attr()` validation, sample-size accounting
  (`perf_prepare_sample()` / `perf_prepare_header()` / `perf_sample_ustack_size()`),
  group attach/detach lifetime, ring-buffer mmap accounting, and the newer
  `PERF_SAMPLE_REGS_*` SIMD / `defer_callchain` / `sigtrap` paths. No build/run
  performed (per instructions); arithmetic for F1 was simulated in Python.
- Duplicate gate: **UNVERIFIED for every finalist** — see table at the end.
  Scores are capped accordingly; re-run the lore/PatchWork/syzbot gate before
  submitting any of these.

---

## F1 — Sample `header.size` (u16) truncation: `STACK_USER` is sized before `REGS_INTR` is accounted

- Score: **3/5** (deterministic, unprivileged, ring-buffer accounting corruption;
  writes stay inside the ring pages because the output copy wraps per-page, so
  no direct heap overflow — hence not higher)
- Duplicate status: **UNVERIFIED** (gate unreachable, see table)

### Root cause

`perf_prepare_sample()` processes sample components in an order where the
user-stack size cap is computed *before* the interrupt-register dump is added
to `data->dyn_size`, despite the in-code warning at
`core.c:8884-8889`:

> "Either we need PERF_SAMPLE_STACK_USER bit to be always processed as the
> last one or have additional check added in case new sample type is added,
> because we could eat up the rest of the sample size."

Key lines (all `kernel/events/core.c`, re-read confirmed):

- `core.c:8890-8895` — `u16 stack_size = event->attr.sample_stack_user;`
  `u16 header_size = perf_sample_data_size(data, event);`
  `stack_size = perf_sample_ustack_size(stack_size, header_size, ...)`
  (note the u16 truncation of `perf_sample_data_size()`'s u32 return at 8891).
- `core.c:8017-8058` — `perf_sample_ustack_size()`: caps the stack dump so
  that *current* `header_size + stack_size` fits U16_MAX (lines 8045-8054),
  i.e. it fills essentially all remaining sample space up to 64 KiB.
- `core.c:8930-8948` — only *after* the stack accounting,
  `PERF_SAMPLE_REGS_INTR` adds `8 + hweight64(sample_regs_intr)*8`
  (+ SIMD size via `perf_update_xregs_size()` at 8941-8942) to `dyn_size`.
- `core.c:8982-9001` — `PERF_SAMPLE_AUX` is also processed after the stack
  and repeats the same u16 truncation pattern (`u16 header_size =
  perf_sample_data_size(...)` at 8984, `U16_MAX - header_size` at 8994);
  it at least has an explicit `WARN_ON_ONCE` at 8999.
- `core.c:9011` — `header->size = perf_sample_data_size(data, event);`
  silently truncates the u32 total into the u16 `perf_event_header.size`
  field; the only guard is `WARN_ON_ONCE(header->size & 7)` at 9022, which
  checks alignment of the *truncated* value.
- `core.c:9087` — `__perf_event_output()` passes the truncated
  `header.size` to `output_begin()`, and
  `ring_buffer.c:222-226` (`__perf_output_begin()`) advances `rb->head` by
  only that truncated size, while `perf_output_sample()` (`core.c:8413+`,
  REGS_INTR block at 8563-8585, STACK_USER at 8548-8552) then writes the
  full, untruncated record. Result: head/reservation accounting desync,
  bytes written over subsequent ring slots, and a userspace-visible record
  whose `header.size` is garbage (can be as low as 8).

Contrast with the newer deferred-callchain path, which does this correctly:
`core.c:10565-10569` caps `nr` against
`round_down(U16_MAX - sizeof(event) - sizeof(u64) - id_size, sizeof(u64))`
before computing `size`. The generic sample path has no equivalent cap.

### Deterministic trigger (software event, own task, no privilege needed)

```c
struct perf_event_attr attr = {
    .type = PERF_TYPE_SOFTWARE,
    .config = PERF_COUNT_SW_CPU_CLOCK,
    .sample_period = 1,
    .sample_type = PERF_SAMPLE_IP | PERF_SAMPLE_TID |
                   PERF_SAMPLE_STACK_USER | PERF_SAMPLE_REGS_INTR,
    .sample_stack_user = 65528,              /* < USHRT_MAX, 8-aligned: passes core.c:13867-13870 */
    .sample_regs_intr = 1ULL << PERF_REG_X86_SP, /* bit 7; passes perf_reg_validate */
    .disabled = 0,
};
int fd = perf_event_open(&attr, 0, -1, -1, 0);
/* mmap a largish ring (e.g. 256+ data pages), enable, then run a loop
 * that touches a >=64 KiB-deep/wide user stack so the stack dump is real. */
```

Simulated accounting for exactly this shape (`sample_id_all=0`,
`perf_sample_data_size()` pre-stack = 8 (header) + 8 (IP in `header_size`)
+ 8 (`id_header_size` for TID) = 24):

| Step | Value |
|---|---|
| `perf_sample_ustack_size(65528, 24)` | header+16 = 40; 40+65528 overflows u16 → stack = `round_up(65535-40-8,8)` = **65488** |
| Pre-INTR total (`perf_sample_data_size`) | 24 + 8 (static size) + 8 (dyn size) + 65488 = **65528** |
| + REGS_INTR (abi 8 + 1 reg × 8) | **65544** |
| `header.size` after u16 truncation at `core.c:9011` | 65544 mod 65536 = **8** |

With a full GP `sample_regs_intr` mask the truncation is 216 instead of 8 —
either way the reserved ring space and the bytes written disagree by
16…240+ bytes per sample, every sample.

Expected observable: first ring record has `header.size == 8` (or otherwise
far smaller than the bytes actually emitted), `data_head` advances by only
that truncated amount per record, and the record stream desynchronises
(stack-dump bytes are re-interpreted as record headers).

### Same root cause, admin-assisted variant (not scored separately)

Raising `/proc/sys/kernel/perf_event_max_stack` (allowed up to 640 KiB,
`callchain.c:25,310-311`) and building a user callchain deeper than
~8192 frames likewise yields `dyn_size` > 64 KiB through
`perf_sample_save_callchain()` and hits the identical truncation at
`core.c:9011`. Default sysctl (127, `PERF_MAX_STACK_DEPTH`,
`include/uapi/linux/perf_event.h:1326`) does not reach it; the
`STACK_USER|REGS_INTR` variant above needs no sysctl change.

### Suggested fix direction

Account for `PERF_SAMPLE_REGS_INTR` (and any post-stack dyn_size additions)
*before* capping the user stack in `perf_sample_ustack_size()` — i.e.
exclude the not-yet-added intr size when computing the stack budget at
`core.c:8891`, mirroring the AUX sizing at 8984-8996 — and/or make
`perf_prepare_header()` drop/clamp (not truncate) samples whose true size
exceeds U16_MAX. Moving `STACK_USER` handling last, as its own comment at
8885-8888 already suggests, is the cleanest form.

---

## F2 — Repeated `mmap()` of the same perf ring buffer leaks `perf_mlock` accounting

- Score: **2/5** (self-inflicted per-uid accounting leak → eventual spurious
  `-EPERM` on later perf mmaps; no memory unsafety)
- Duplicate status: **UNVERIFIED** (gate unreachable, see table)

### Root cause (`kernel/events/core.c`, re-read confirmed)

- `core.c:7350-7357` — re-mapping an existing buffer:
  `refcount_inc_not_zero(&rb->mmap_count)` succeeds, the comment even says
  "managed to mmap() the same buffer multiple times", and the code calls
  `perf_mmap_account(vma, user_extra, extra)` with
  `user_extra = nr_pages` (total pages incl. control page, set at 7322)
  *every time*, with `extra = 0`.
- `core.c:7389` — first mmap accounts exactly once the same way.
- `core.c:7113-7115` — on close, `perf_mmap_unaccount()` runs only when
  `refcount_dec_and_test(&rb->mmap_count)` reaches zero, i.e. once, no
  matter how many times the buffer was mapped
  ("If there's still other mmap()s of this buffer, we're done.").
- `core.c:7466` — the AUX path has the identical asymmetry:
  `perf_mmap_account()` is unconditional on every `perf_mmap_aux()` call
  (even when `rb_has_aux()` was already true, `extra = 0` at 7441-7464),
  while the decrement is once-only in the
  `refcount_dec_and_mutex_lock(&rb->aux_mmap_count, ...)` branch at
  `core.c:7082-7094`.

Net: mmap the same fd N times, munmap all N → `user->perf_mlock` keeps
`(N-1) × nr_pages` phantom pages forever (for that uid). Repeat and
`perf_mmap_calc_limits()` (`core.c:7267-7300`) starts failing against
`sysctl_perf_event_mlock` even with no rings held. Minor corollary: the
single AUX unaccount subtracts `rb->aux_mmap_locked` from the *last closer's*
`vma->vm_mm->pinned_vm` (`core.c:7094`) while crediting `rb->mmap_user`
(the first mapper), so the charge and the uncharge need not even be to the
same user/mm if the fd was shared.

### Trigger sketch

```c
fd = perf_event_open(...);                       /* any own-task event */
for (i = 0; i < 64; i++)
    p[i] = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0); /* same size each time */
for (i = 0; i < 64; i++) munmap(p[i], size);
/* user->perf_mlock now inflated by 63 * pages; iterate until fresh
 * perf_event_open+mmap returns -EPERM despite nothing being mapped. */
```

Suggested fix direction: account only on the first mapping (charge at
`rb_alloc` time / when `mmap_count` transitions 0→1), or unaccount
symmetrically on every close, for both the data and AUX sub-buffers.

---

## F3 — `wakeup_events` u32 → int truncation makes the wakeup threshold negative

- Score: **2/5** (wakeup-per-sample storm on the caller's own ring buffer,
  shared-counter pollution for co-redirected events; no unsafety)
- Duplicate status: **UNVERIFIED** (gate unreachable, see table)

### Root cause

- ABI field is `__u32 wakeup_events` (`include/uapi/linux/perf_event.h:474`),
  and `perf_copy_attr()` (`core.c:13769+`) places no bound on it.
- `core.c:8607` — `int wakeup_events = event->attr.wakeup_events;`
  Values ≥ 2^31 become negative (implementation-defined, in practice
  sign-wrapping). Validation elsewhere is careful about exactly this class
  (e.g. `sample_period & (1ULL<<63)` rejected at `core.c:14139`), but this
  field was missed.
- `core.c:8609-8616` — with a negative threshold,
  `events >= wakeup_events` is always true: every sample does
  `local_sub(wakeup_events, &rb->events)` (subtracting a negative = adding
  ~2^31 to the shared `rb->events` counter each sample) and
  `local_inc(&rb->wakeup)`, forcing `perf_output_wakeup()` /
  `irq_work_queue()` on every record (`ring_buffer.c:134-135` path via
  `perf_output_put_handle`). The counter is per-ring-buffer, so a
  co-redirected event (`PERF_EVENT_IOC_SET_OUTPUT`) with a sane
  `wakeup_events` inherits the polluted counter.

### Trigger sketch

```c
attr.watermark = 0;
attr.wakeup_events = 0x80000000;   /* or 0xFFFFFFFF */
fd = perf_event_open(&attr, 0, -1, -1, 0);   /* succeeds */
/* mmap ring, enable: poll() reports readable after the *first* sample and
 * after every sample, instead of ~never; rb->events jumps by ~2^31/sample. */
```

Suggested fix direction: reject `wakeup_events > INT_MAX` in
`perf_copy_attr()`, or compare in u32/u64 against the `local_t` counter
without the int funnel at `core.c:8607,8611`.

---

## Investigated and rejected (no finalist)

- **SIMD register sampling size overflow** (`core.c:7919-7953, 8786-8807`):
  x86 `perf_simd_reg_validate()` bounds one side to ≲2.2 KiB
  (32 vec regs × 8 qwords × 8 B + pred + header) and the weak generic
  `perf_simd_reg_validate()` at `core.c:7988-7992` fails closed with
  `-EINVAL` on arches without an implementation. `event_has_simd_regs()`
  (`include/linux/perf_event.h:1523-1532`) also gates both the size
  accounting and the output on `REGS_USER|REGS_INTR` actually being in
  `sample_type`, so unvalidated masks for a non-requested side are unused.
  Combined user+intr SIMD still fits comfortably in u16. Not reachable.
- **`sample_max_stack` int truncation**: the UAPI field is `__u16`
  (`perf_event.h:527`), so the `int` parameter of
  `get_callchain_buffers()` (`callchain.c:110,130`) cannot go negative;
  values above the sysctl are rejected with `-EOVERFLOW`. Dead end.
- **Deferred callchain** (`core.c:8751-8779, 10553-10606`;
  `callchain.c:254-263`): the `PERF_RECORD_CALLCHAIN_DEFERRED` record size
  is properly capped at `core.c:10566-10569`. One cosmetic issue noted but
  not scored: if `perf_event_max_contexts_per_stack` is 0/1, the
  `PERF_CONTEXT_USER_DEFERRED`+cookie stores at `callchain.c:261-262` can
  fail silently (`contexts_maxed`), leaving an orphan deferred record —
  no memory-safety impact. Cookie handling and crosstask exclusion
  (`core.c:8771-8773`) otherwise look correct.
- **`perf_output_copy_aux()` `from == to`** (`ring_buffer.c:587-618`):
  a zero-length copy would walk the whole AUX buffer, but the only caller
  (Intel PT snapshot, `arch/x86/events/intel/pt.c:1770`) is reached with
  `size > 0` (guarded by `perf_aux_sample_output()` at `core.c:8180`), and
  `from == to` there legitimately means "the whole buffer". Not
  user-reachable with size 0. Dropped.
- **Group detach lifetime** (`perf_group_detach()` `core.c:2392-2441`,
  `list_del_event()` 2227-2256, `move_group` 14409-14444): refcounts,
  `group_generation` checks in the read path (`core.c:6155-6160`), and
  `perf_event_validate_size()` re-checks (2160-2189) all looked sound;
  `PERF_EVENT_IOC_SET_OUTPUT` cycle formation is blocked by the
  `mmap_count` gate at `core.c:13983`. No deterministic UAF found.
- **`PERF_EVENT_IOC_MODIFY_ATTRIBUTES`** (`core.c:6736-6745, 3513-3559`):
  only `sig_data` is copied for non-breakpoint events and the ioctl
  returns `-EOPNOTSUPP`; `sig_data` is copied *before* validation, so a
  failing modify still overwrites it (and can half-update children) —
  own-event cosmetic issue only. Not scored.
- **`sigtrap`/`remove_on_exec` races** (`core.c:7656-7686, 10961+,
  13902-13906, 15190-15196`): open-time permission now requires
  `CAP_KILL`+ptrace-attach checks for other tasks (`core.c:14057-14079`),
  exec removal and `TASK_TOMBSTONE`/state re-checks in
  `perf_sigtrap()` cover the queued-signal races I probed. No gap found.
- **`namespaces` side-band** (`core.c:9637-9739`): requires
  `perfmon_capable()` at open (`core.c:14130-14133`); record size is a
  fixed struct with zero-initialised slots. No issue.

## Duplicate-check gate (HARD GATE — all finalists UNVERIFIED)

Web access from this environment was blocked on every channel tried on
2026-12-14. Queries attempted, verbatim:

1. `websearch`: `"perf_sample_ustack_size" overflow STACK_USER`,
   `linux kernel perf_event U16_MAX header size overflow
   PERF_SAMPLE_STACK_USER REGS_INTR perf_sample_ustack_size`,
   `syzbot perf_event_open sample_stack_user overflow header.size truncated`,
   `perf_mmap_account leak repeated mmap perf_mlock accounting kernel bug`,
   `linux perf wakeup_events int truncation u32 perf_output_sample wakeup`
   → all failed: `HTTP 402` (search provider billing/unavailable).
2. `webfetch`/`fetch` to `https://lore.kernel.org/all/?q=perf+sample_stack_user+U16_MAX+overflow`
   and `https://patchwork.kernel.org/search/?q=perf+header+size+overflow+STACK_USER`
   and `https://patchwork.kernel.org/api/patches/?search=...`
   → Anubis bot-challenge page ("Making sure you're not a bot!"), no results.
3. `https://syzkaller.appspot.com/dashboard/search?query=perf_event+sample_stack_user`
   → HTTP 404; dashboard bug lookup also 404. No syzbot verdict obtainable.
4. Brave Search (via `fetch`): `"perf_sample_ustack_size" overflow`,
   `"PERF_SAMPLE_STACK_USER" "REGS_INTR" overflow header size kernel perf`,
   `"perf_mmap_account"`, `syzbot "perf_event_open" "sample_stack_user"`
   → HTTP 429 captcha ("request has been flagged as suspicious").
5. Bing (via `fetch`): the six queries in (1) plus
   `linux perf sample size overflow "U16_MAX" PATCH`
   → HTTP 200 but only generic/unrelated results (baidu/microsoft/whatsapp);
   no lore/PatchWork/syzbot hit surfaced. This is *absence of evidence in
   garbage results*, not evidence of absence.

Verdicts: F1 **UNVERIFIED**, F2 **UNVERIFIED**, F3 **UNVERIFIED**.
No duplicate was identified in the accessible returns, but uniqueness is
*not* established. Before any submission, re-run: lore search
(`perf_sample_ustack_size`, `perf_prepare_header U16_MAX`,
`PERF_SAMPLE_STACK_USER REGS_INTR`, `perf_mmap_account`,
`wakeup_events`), PatchWork search for the same, and syzbot dashboard
search for `perf_event_open` + `sample_stack_user` / `wakeup_events`.
Perf is heavily fuzzed and patched; treat all three as unconfirmed until
that gate passes.

## Constraints honoured

Kernel tree untouched (read-only audit), no builds/runs/commits, no files
written outside `D:\bugs-in-linux` (this report only; arithmetic simulated
in-memory), scratch artifacts: none left behind.
