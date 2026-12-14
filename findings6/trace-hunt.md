# kernel/trace hunt — findings6/trace-hunt.md

- Date: 2026-12-14. Scope (exclusive): `linux/kernel/trace/` only.
  Kernel tree: VERSION=7 PATCHLEVEL=4 SUBLEVEL=0 EXTRAVERSION=-rc6
  (`linux/Makefile:1-5`, re-read). Kernel was READ-ONLY; no
  build/run/commit performed, nothing outside `findings6/trace-hunt.md`
  written except scratch arithmetic checks under
  `artifacts/tmp-w6-trace/` (removed). Every line number below was
  re-read and confirmed in the final pass (noted per finding); the
  numeric wraps were additionally reproduced with a small Python
  model of the C conversions (truncation/saturation semantics taken
  from `lib/kstrtox.c:85-96` and `lib/vsprintf.c:111-131`, context
  only).
- Duplicate-search HARD GATE: **UNVERIFIED for every finalist** —
  `websearch` returned HTTP 402 for all queries and lore/Patchwork
  returned an Anubis bot-wall (exact attempts per finding). Do not
  submit any of these without a fresh lore/Patchwork/syzbot check by
  a human with working web access. No finding below is claimed novel.
- Scores are confidence/mergeability as a small fix patch, /5,
  including proof feasibility. All tracefs write paths here are
  root/tracing-group only (0640), so no finding is rated above 3.5:
  the bugs are real kernel oopses/logic errors reachable by the
  privileged tracing user, not unprivileged escalations.

---

## F1. `user_events` struct field size is unbounded: `u32` offset accumulation wraps, validator then reads ~1.4 GB past the ring-buffer entry — 3.5/5

- Sites (re-read confirm):
  - `trace_events_user.c:1276-1277` — struct size parsed with no cap:
    ```c
    if (kstrtou32(part, 10, &size))   /* size is int */
        return -EINVAL;
    ```
    Contrast `char[N]`, capped at `MAX_FIELD_ARRAY_SIZE`=1024
    (`trace_events_user.c:39`, `:1074-1075`).
  - `trace_events_user.c:1296` — offsets accumulate in `u32`:
    `*offset = saved_offset + size;` (wraps mod 2^32).
  - `trace_events_user.c:1180`, `:1188`, `:1202` —
    `validator->offset = offset;` / `field->offset = offset;` /
    `user->min_size = (offset + size) - sizeof(struct trace_entry);`
    `min_size` is **overwritten by each field in parse order**, not
    max'ed, and `offset` is an `int` parameter, so a wrapped `u32`
    offset becomes negative and `(offset + size)` in `int`
    arithmetic overflows/wraps to a small positive value.
  - `trace_events_user.c:1608-1611` — the consumer trusts
    `min_size` completely:
    ```c
    pos = data + validator->offset;
    /* Already done min_size check, no bounds check here */
    loc = *(u32 *)pos;
    ```
  - `trace_events_user.c:2320` — the only write-path gate is
    `if (i->count < user->min_size) return -EINVAL;`
  - Registration (`user_event_parse()`, `:2182`) imposes no total
    field-size limit anywhere.
- Deterministic wrap (verified numerically; `sizeof(trace_entry)`
  is 8, `include/linux/trace_events.h:85-90`). Register fields
  (syntax per `Documentation/trace/user_events.rst:163`,
  `struct mytype myname 20`):
  ```
  struct a f1 1431655765;__data_loc char s;struct a f3 1431655765;struct a f4 1431655765
  ```
  | field | saved offset (u32) | next offset (u32) | min_size after (int32) |
  |---|---|---|---|
  | f1 struct 1431655765 | 8 | 1431655773 | 1431655765 |
  | `__data_loc char s` (validator) | **1431655773** | 1431655777 | 1431655769 |
  | f3 struct 1431655765 | 1431655777 | 2863311542 | -1431655762 (wrapped) |
  | f4 struct 1431655765 | 2863311542 → int -1431655754 | 11 (wrapped) | **3** |
  Final `min_size == 3`, but the validator list still holds offset
  1431655773.
- Trigger: as root (or tracing-group user), register the above
  user event (via `/sys/kernel/tracing/dynamic_events` or the
  `user_events_data` registration ioctl), enable it
  (`echo 1 > .../events/user/<name>/enable`), then write a short
  payload (index word + ≥3 bytes) to `user_events_data`.
  `user_events_write` passes the `min_size==3` gate, reserves a
  ~small ring-buffer entry, and `user_event_validate()` dereferences
  `entry + 1431655773` at `:1611` — a wild read ~1.4 GB past the
  entry, i.e. a kernel page fault/oops in the writer's context
  (the same wrapped offsets also corrupt `field->offset` for the
  print path). `CONFIG_USER_EVENTS` is default-n
  (`Kconfig:949-953`), so this needs it enabled (normal for
  kproof-style custom builds; many distro kernels enable it).
- Likely fix: cap the struct size (e.g. reuse the `char[N]` bound
  or the maximum ring-buffer event size) and use
  `check_add_overflow()` when accumulating `offset`, rejecting the
  registration if the total exceeds a sane bound; also make
  `min_size` a true maximum over fields, and add a defensive
  `validator->offset + sizeof(u32) > len` check in
  `user_event_validate()`. (Related minor in the same function:
  `pos - 1` is dereferenced at `:1626` when a crafted `loc==0`
  gives `size==0`, a 1-byte read before `data` for non-rel
  validators — negligible impact, noted only.)
- Proof feasibility: **QEMU-feasible and deterministic**: custom
  kernel with `CONFIG_USER_EVENTS=y`, register + enable + write as
  above; expect an oops at `user_event_validate` instead of the
  registration being refused. Arithmetic reproduced offline.
- Duplicate search: **UNVERIFIED**. Attempts:
  `websearch("lore patch user_events struct field size offset wrap validator trace_events_user")`
  -> HTTP 402; `webfetch(https://lore.kernel.org/all/?q=user_event_parse_field+struct+size)`
  -> Anubis bot-wall.

## F2. `$argN` BTF expansion truncates via `simple_strtoul` into `int`: negative index bypasses the bounds check and reads `params[INT_MIN]` — 3.5/5

- Sites (re-read confirm):
  - `trace_probe.c:2337` — `int i, j, n, used, ret, ...;`
  - `trace_probe.c:2388` — `n = simple_strtoul(argv[i] + 4, &type, 10);`
    (return type `unsigned long`; `simple_strtoul` saturates to
    `ULLONG_MAX` on overflow, `lib/kstrtox.c:88`.)
  - `trace_probe.c:2394-2399` — only `n == 0` is rejected, then
    `sprint_nth_btf_arg(n - 1, ...)`.
  - `trace_probe.c:2308-2319` — the callee takes `int idx` and
    checks only the upper bound:
    ```c
    if (idx >= ctx->nr_params) { ... return -ENOENT; }
    name = btf_name_by_offset(ctx->btf, ctx->params[idx].name_off);
    ```
- Verified conversions (Python model):
  - `$arg4294967295` → `(int)n == -1`, idx `-2` → `params[-2]`
    (small OOB read before the BTF param array).
  - `$arg2147483649` → `(int)n == -2147483647`, idx `INT_MIN` →
    `params[INT_MIN]`, i.e. a read ~16 GiB below the BTF blob
    (8-byte `btf_param` × INT_MIN) — deterministic page fault.
  - `$arg4294967297` → `n == 1`, silently aliases `$arg1`.
  Contrast the non-BTF path `parse_probe_var_arg()`, which bounds
  the same user number: `param > PARAM_MAX_STACK` rejected
  (`trace_probe.c:1391-1394`). The expansion path bypasses it
  because `$argN` is rewritten to a BTF arg *name* before that
  parser runs.
- Trigger (root): with `CONFIG_KPROBE_EVENTS` (default y,
  `Kconfig:802-809`) + `CONFIG_PROBE_EVENTS_BTF_ARGS` (default y,
  `Kconfig:778-788`, needs `CONFIG_DEBUG_INFO_BTF`):
  `echo 'p:wevt vfs_read($arg2147483649)' > /sys/kernel/tracing/kprobe_events`
  `vfs_read` must resolve in BTF with ≥1 param so
  `query_btf_context()` (`trace_probe.c:550-590`) sets
  `ctx->params`/`nr_params > 0`; `argv_has_var_arg()` accepts any
  `$arg<digit...>` (`:2287-2290`).
- Likely fix: parse into `unsigned long`, reject `n == 0` and
  `n > ctx->nr_params` (or `n > INT_MAX`) before narrowing; add
  `idx < 0` to the check in `sprint_nth_btf_arg()` as defence in
  depth.
- Proof feasibility: **QEMU-feasible**: BTF-enabled kernel (vmlinux
  BTF present on typical distro/kproof configs), root shell, one
  echo; expect oops in `sprint_nth_btf_arg` instead of `-ENOENT`.
  The `-2` variant may silently return `-ENOENT` via a garbage
  `name_off`, so use the INT_MIN variant for the demo.
- Duplicate search: **UNVERIFIED**. Attempts:
  `websearch("lore patch traceprobe $arg sprint_nth_btf_arg negative index nr_params")`
  -> HTTP 402; `webfetch(https://patchwork.kernel.org/api/1.2/patches/?q=sprint_nth_btf_arg)`
  -> Anubis bot-wall.

## F3. Bitfield parser: `bw + bo` wraps before the bounds check, storing out-of-range shifts that later execute as UB shifts — 3/5

- Sites (re-read confirm):
  - `trace_probe.c:1849-1881` (`__parse_bitfield_probe_arg`):
    ```c
    bw = simple_strtoul(bf + 1, &tail, 0);   /* :1860, saturates to ULONG_MAX */
    ...
    bo = simple_strtoul(bf, &tail, 0);       /* :1866 */
    ...
    code->lshift = BYTES_TO_BITS(t->size) - (bw + bo);   /* :1876 */
    code->rshift = BYTES_TO_BITS(t->size) - bw;          /* :1877 */
    code->basesize = t->size;                            /* :1878 */
    return (BYTES_TO_BITS(t->size) < (bw + bo)) ? -EINVAL : 0;  /* :1880 */
    ```
    `lshift`/`rshift`/`basesize` are `unsigned char`
    (`trace_probe.h:138-141`), so the wrapped arithmetic is
    truncated on store, and the validation runs *after* the insn
    is already mutated.
  - Consumer `trace_probe_tmpl.h:29-49` (`fetch_apply_bitfield`)
    does `*(u32 *)buf <<= code->lshift; *(u32 *)buf >>= code->rshift;`.
- Verified: with `bw = ULONG_MAX` (input `b18446744073709551616`
  saturates, or the exact `b18446744073709551615`) and `bo = 1`:
  `bw + bo == 0` (mod 2^64), the `:1880` check `32 < 0` is false,
  so the probe is **accepted** with `lshift=32`, `rshift=33` for a
  `u32` — shifts ≥ operand width at `trace_probe_tmpl.h:41-42`
  (C UB; x86 masks the count, UBSAN build reports
  shift-out-of-range). Any non-wrapping oversize (e.g. `b33@0/32`)
  is correctly rejected, so this is specifically the wrap hole.
- Trigger (root): `echo 'p:wevt vfs_read(arg1=@<sym>:b18446744073709551616@1/32)' >> /sys/kernel/tracing/kprobe_events`
  (base type/size from the trailing `/32`, `trace_probe.c:121-145`;
  syntax as in `tools/testing/selftests/ftrace/test.d/kprobe/kprobe_args_symbol.tc:22`).
  The write succeeds where every sane input is refused; enabling
  the probe then executes the UB shifts on each hit.
- Likely fix: validate before mutating and without the sum:
  `if (!bw || bw > bits || bo > bits - bw) return -EINVAL;` placed
  before the `code->` stores (mirrors `parse_btf_bitfield()`,
  `trace_probe.c:896-900`, which checks before writing).
- Proof feasibility: **QEMU-feasible without a crash**: on a
  stock kernel the malicious write is accepted (vs `-EINVAL` for
  the fix / for `b33@0/32`), and on a UBSAN kernel the first hit
  logs `shift exponent ... is too large`. Deterministic.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("syzbot trace_probe bitfield bw bo overflow simple_strtoul __parse_bitfield_probe_arg")`
  -> HTTP 402.

## F4. ftrace func-command empty count (`func:traceoff:`) registers count-probes with sentinel `-1` that disables them; counts > LONG_MAX also go negative — 2.5/5

- Sites (re-read confirm):
  - `ftrace.c:5857-5863` — command dispatch passes
    `next` (non-NULL, empty string for a trailing colon) as
    `param` to the callback: `func=...:traceoff:` → `param=""`.
  - `trace_functions.c:905-907`, `:922` — ops are chosen by
    `param ? &traceoff_count_probe_ops : &traceoff_probe_ops`
    (empty string is truthy → count ops).
  - `trace_functions.c:861`, `:875-889` — `void *count = (void *)-1;`
    then `number = strsep(&param, ":")`, and
    `if (!strlen(number)) goto out_reg;` registers with the
    untouched sentinel `-1` still in `count`:
    ```c
    ret = register_ftrace_function_probe(glob, tr, ops, count);  /* :889 */
    ```
  - Consumer `trace_functions.c:691-695` (`update_count`):
    `if (*count <= 0) return 0;` — `-1` means the probe **never
    fires**, and the print path shows `count=-1` instead of
    `:unlimited` (`:729-735`). The snapshot twin is identical:
    `trace_snapshot.c:938`, `:949`, `:962-971`, consumer
    `:856-862`.
  - Second symptom, same storage: `kstrtoul(number, 0,
    (unsigned long *)&count)` (`trace_functions.c:884`) accepts
    values ≥ 2^63, which are then interpreted as negative `long`
    via `(long *)ftrace_func_mapper_find_ip(...)` — a huge count
    silently behaves as "disabled".
  - Contrast (the correct pattern in-tree):
    `trace_events.c:4529-4542` returns `-EINVAL` on empty number,
    as does `event_trigger_parse_num()`
    (`trace_events_trigger.c:1018-1019`).
- Trigger (root): 
  `echo 'vfs_read:traceoff:' > /sys/kernel/tracing/set_ftrace_filter`
  succeeds, `set_ftrace_filter` reads back
  `vfs_read:traceoff:count=-1`, and hitting `vfs_read` never turns
  tracing off (likewise `:snapshot:` via `trace_snapshot.c` and
  `:traceon:`; `:dump:` is unaffected because its callback forces
  param `"1"`, `trace_functions.c:939-941`. The `stacktrace:`
  variant instead decrements the negative counter forever at
  `:665-675`, i.e. behaves unlimited while printing `count=-1`).
- Likely fix: in both callbacks, treat empty `number` as either
  `-EINVAL` (matching `trace_events.c`) or re-select the plain
  (unlimited) ops before registering; and reject
  `count > LONG_MAX` from `kstrtoul`. One-to-three lines per file.
- Proof feasibility: **QEMU-trivial, no crash**: compare
  `set_ftrace_filter` readback and trace on/off behaviour for
  `vfs_read:traceoff:` vs `vfs_read:traceoff` vs
  `vfs_read:traceoff:3`. Logic-only impact, hence 2.5/5.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("lore patch ftrace traceoff count empty sentinel update_count")`
  -> HTTP 402.

## F5. KB-scaling writers overflow before their range checks: `buffer_subbuf_size` and `buffer_size_kb` accept wrapped sizes — 2/5

- Sites (re-read confirm):
  - `trace.c:8357-8364` (`buffer_subbuf_size_write`):
    ```c
    val *= 1024; /* value passed in is in KB */
    pages = DIV_ROUND_UP(val, PAGE_SIZE);   /* pages is int */
    order = fls(pages - 1);
    if (order < 0 || order > 7) return -EINVAL;
    ```
    `val` is never range-checked before the multiply; the result
    is truncated into `int pages`. Verified: input
    `18014398509481988` (2^54+4 KB) → `val*1024` wraps to 4096 →
    `pages=1`, `order=0`, **accepted** (subbuf order set to 0
    instead of `-EINVAL`); input `8589934592` (2^33 KB) →
    quotient 2^31 truncated to `INT_MIN`, making `pages - 1`
    signed-overflow UB.
  - Same shape at `trace.c:5781-5782` (`tracing_capacity_write`):
    `val <<= 10;` unchecked — input `18014398509481985` (2^54+1 KB,
    after the `!val` check at `:5777`) wraps to a 1024-byte resize
    request. Downstream `ring_buffer_resize()`/
    `rb_calculate_nr_pages()` (`ring_buffer.c:646-649`) then
    applies the minimum-pages floor, so the effect is "absurd
    input silently becomes a tiny/odd buffer" rather than
    corruption — the resize itself is internally consistent
    (checked, see Not-claimed).
- Trigger (root): `echo 18014398509481988 > /sys/kernel/tracing/buffer_subbuf_size`
  succeeds and changes the order to 0; expected `-EINVAL`.
- Likely fix: bound `val` before scaling (valid subbuf KB range
  is 4..512 for orders 0..7; capacity is bounded by
  `ring_buffer_alloc` feasibility) or use
  `check_mul_overflow`/`check_shl_overflow` and unsigned `pages`.
- Proof feasibility: QEMU-trivial readback (write, then read
  `buffer_subbuf_size`/`buffer_size_kb`); logic-only impact and
  root-only, hence 2/5. The INT_MIN variant is UB territory and
  should not be the headline repro.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("lore patch buffer_subbuf_size_write val *= 1024 overflow tracing_capacity_write <<= 10")`
  -> HTTP 402.

## F6. `trace_pid_write()` truncates user PID through `pid_t`: `4294967297` silently becomes PID 1 — 2/5

- Sites (re-read confirm):
  - `trace_pid.c:214-222`:
    ```c
    if (kstrtoul(parser.buffer, 0, &val)) break;   /* val: unsigned long */
    pid = (pid_t)val;                              /* truncates mod 2^32 */
    if (trace_pid_list_set(pid_list, pid) < 0) { ret = -1; break; }
    ```
    `trace_pid_list_set()` takes `unsigned int` and rejects
    `>= MAX_PID (1<<30)` (`pid_list.c:90-105`, `:180-181`), but
    only *after* the truncation, so values ≥ 2^32 alias onto
    valid small PIDs (verified: `4294967297` → pid 1;
    `18446744073709551615` → pid -1 → rejected, but with
    `ret = -1` at `trace_pid.c:220`, which surfaces as `-EPERM`
    from write(2) instead of `-EINVAL`).
- Trigger (root): `echo 4294967297 > /sys/kernel/tracing/set_ftrace_pid`
  (or any `*_pid` tracefs file using `trace_pid_write()`), then
  read back: the filter contains PID 1, not an error.
- Likely fix: parse with `kstrtoint()`/`kstrtouint()` into a
  `pid_t`/`unsigned int` and reject `val > MAX_PID` before the
  cast; replace the stray `ret = -1` with `-EINVAL`.
- Proof feasibility: QEMU-trivial readback demo; no memory-safety
  impact (the bitmap layer does reject the non-aliased range),
  root-only — hence 2/5, filed as a validation-consistency fix.
- Duplicate search: **UNVERIFIED**. Attempt:
  `websearch("syzbot trace_pid_write pid_t truncation set_ftrace_pid")`
  -> HTTP 402.

---

## Investigated and NOT claimed

- **Histogram `size=` overflow** (`trace_events_hist.c:1424-1446`,
  `parse_map_size`): `roundup_pow_of_two(size)` is UB for
  `size > 2^63` (`1UL << 64`, `include/linux/log2.h:54-58`), but
  in practice every arch path funnels to a value whose `ilog2`
  is outside `[TRACING_MAP_BITS_MIN, MAX]` and is rejected; no
  acceptance path was shown. A `size > (1UL << TRACING_MAP_BITS_MAX)`
  pre-check would be nice hardening, not a claimed bug.
- **Filter predicate counting** (`trace_events_filter.c:2130-2224`
  `calc_stack` vs `:471-532` `predicate_parse`): the two passes
  count differently in principle, but `predicate_parse` has an
  independent `N >= nr_preds` guard (`:529`) and an `op_stack`
  bound (`:516`), and string operands are length-capped
  (`MAX_FILTER_STR_VAL`, `:1818`, `:1983`; numeric operands capped
  at `sizeof(num_buf)`, `:2069`). No overflow path found.
- **Synthetic-event `char[N]`** (`trace_events_synth.c:194-227`):
  digit-count capped (`len > 3` rejected) and size capped at
  `STR_VAR_LEN_MAX`; the `kstrtouint(&size)` int/uint aliasing is
  harmless at these magnitudes.
- **Ring-buffer resize accounting** (`ring_buffer.c:3324+`,
  `ring_buffer_subbuf_order_set:7486+`): internal checks are
  present (`psize` vs `BUF_PAGE_HDR_SIZE`/`RB_WRITE_MASK+1`,
  `rb_resize_disabled`, `nr_pages_to_update` is `long` and the
  reachable `nr_pages` values fit). The only userspace-reachable
  overflow is the F5 entry-point scaling. `simple_ring_buffer_reserve`
  (`simple_ring_buffer.c:236-280`) trusts its `length` argument,
  but the sole in-tree caller passes a fixed test size
  (`remote_test.c:217`) — API contract, not userspace-reachable.
- **`stack_max_size_write`** (`trace_stack.c:338-366`): stores an
  unchecked `unsigned long` into a `long`, but the variable is
  only compared as `unsigned long` (`:167`) and printed as `%ld`;
  a ≥2^63 value becomes a huge threshold / negative readback.
  Cosmetic, root-only — not claimed.
- **`tracing_nsecs_write`** (`trace.c:5192`, `*ptr = val * 1000`)
  and boot-param `set_tracing_thresh` (`trace.c:1047`): wrap only
  thresh values; no structural use. Not claimed.
- **`trace_user_fault_*` buffer API** (`trace.c:6140-6192`):
  convoluted (embedded struct passed by pointer-valued param),
  but both in-scope callers (`trace_syscalls.c:608-656`,
  `trace.c:6454-6479` mark open/release) use it consistently
  under `syscall_trace_lock`/the buffer mutex with matched
  get/put. No refcount hole found by inspection.
- **osnoise/hwlat option writers** (`trace_osnoise.c:2262+`,
  `:2374+`): length-checked copies and `cpulist_parse()` into a
  fresh cpumask; no parsing overflow found.

## Method / scope reminder

Manual audit of `trace_events_user.c`, `trace_probe.c` (+tmpl/h),
`trace_functions.c`, `trace_snapshot.c`, `trace_pid.c`/`pid_list.c`,
`trace.c` (buffer writers, parser, mark/err-log, dyn-event command
runner), `ring_buffer.c` and `simple_ring_buffer.c` (resize/reserve
paths), `trace_events_filter.c`, `trace_events_hist.c`,
`trace_events_synth.c`, `trace_events_inject.c`,
`trace_events_trigger.c`, `ftrace.c` (func-command dispatch),
`blktrace.c` (ioctl/sysfs setup), `trace_osnoise.c`, `trace_stack.c`,
`trace_dynevent.c` — all under `linux/kernel/trace/` — with
confirming reads in `lib/kstrtox.c`, `lib/vsprintf.c`,
`include/linux/log2.h`, `include/linux/trace_events.h` and
`Documentation/trace/user_events.rst` (context only). No files
outside `kernel/trace/` are claimed as findings. All duplicate
checks are UNVERIFIED (see header) — re-run lore/Patchwork/syzbot
searches before acting on any item.
