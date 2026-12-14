# kproof serial-core hunt — 2026-12-14

Scope (exclusive): `drivers/tty/serial/serial_core.c`,
`drivers/tty/serial/8250/` core (`8250_core.c`, `8250_port.c`),
`drivers/tty/vt/vt.c` console paths. Kernel tree at `D:\bugs-in-linux\linux`
read-only; no kernel files modified, no build/run performed.
Excluded per brief: `tty_signal_session_leader` pid-ref leak (queued),
`tty_io.c` session logic.

Method: full re-read of `serial_core.c`; targeted re-reads of 8250 port/core
and vt console paths; logic simulation of the baud-rate helpers in Python
(inline, no kernel execution) to confirm the arithmetic chain.

## Summary

| # | Bug | Trigger | Score /5 | Duplicate gate |
|---|-----|---------|----------|----------------|
| F1 | `TIOCSSERIAL` `baud_base` signed overflow wraps `uartclk` to 16; `uart_get_baud_rate()` then returns 0; `DIV_ROUND_CLOSEST(uartclk, 16*0)` division-by-zero in `uart_get_divisor()` | `TIOCSSERIAL` (CAP_SYS_ADMIN) + `TCSETS` on 8250 | **4/5** | UNVERIFIED (see gate) |
| F2 | `custom_divisor` accepted verbatim (0 / negative→huge unsigned); divisor latch written 0x0000 on 8250 | `TIOCSSERIAL` with `UPF_SPD_CUST`, then `TCSETS` B38400 | **2/5** | UNVERIFIED |
| F3 | `probe_baud()` divides by hardware divisor latch with no zero check — investigated, **not a TIOC bug** (boot cmdline only, reset-state dependent) | `console=uart8250,io,0x3f8` (no options) | 1/5, reject | UNVERIFIED |

No VT finalist survived re-read (see "VT investigated" below).

---

## F1 — baud_base overflow → uartclk wrap → divide-by-zero (4/5)

### Root cause chain (all lines re-read and confirmed)

1. `include/uapi/linux/serial.h:28` — `serial_struct.baud_base` is a signed
   `int`. `include/uapi/linux/serial.h:27` — `custom_divisor` also signed int.
2. `drivers/tty/serial/serial_core.c:942-947` (`uart_set_info`):
   ```c
   if (!(uport->flags & UPF_FIXED_PORT)) {
       unsigned int uartclk = new_info->baud_base * 16;
       if (uartclk == 0)
           return -EINVAL;
   }
   ```
   Only a wrapped-to-zero result is rejected. For
   `baud_base = 0x10000001` (268435457, fits in signed int) the multiplication
   is signed-int overflow (UB; wraps to 16 in practice), `uartclk == 16 != 0`
   passes.
3. `drivers/tty/serial/serial_core.c:1000-1001` — same expression assigned:
   `uport->uartclk = new_info->baud_base * 16;` → `uartclk = 16`.
4. The only other bounds are lower bounds: core
   `serial_core.c:976-978` (`baud_base < 9600`) and 8250
   `drivers/tty/serial/8250/8250_port.c:3187-3194`
   (`serial8250_verify_port`: `ser->baud_base < 9600`, irq/type checks, **no
   upper bound**). Note overflow at step 2 happens *before* `verify_port` is
   called (`serial_core.c:970-974`), so fixing only the 8250 verifier is
   insufficient.
5. `drivers/tty/serial/8250/8250_port.c:2644-2645`
   (`serial8250_get_baud_rate`): with `uartclk = 16`,
   `min = 16/16/65535 = 0`, `max = (16 + 0)/16 = 1`.
6. `drivers/tty/serial/serial_core.c:508-553` (`uart_get_baud_rate`): the
   clip at lines 543-548 uses `min + 1` / `max - 1`. With a non-NULL `old`
   termios (the normal `TCSETS` path passes the previous termios), try 0
   fails for both new (115200) and old (9600), try 1 clips to
   `max - 1 = 0`, encodes B0, loop ends, `WARN_ON(1)` at line 552 and
   **returns 0** at line 553.
7. `drivers/tty/serial/serial_core.c:570-581` (`uart_get_divisor`):
   `DIV_ROUND_CLOSEST(port->uartclk, 16 * baud)` with `baud == 0` →
   division by zero (`#DE` panic on x86). `uart_update_timeout`
   (`serial_core.c:449-457`, `DIV64_U64_ROUND_UP(temp, baud)`) has the same
   unguarded divisor, called from
   `drivers/tty/serial/8250/8250_port.c:2859` — but the divisor call at
   `8250_port.c:2845-2846` crashes first.

### Trigger (QEMU 8250 feasible)

Stock QEMU `ttyS0` is **not** `UPF_FIXED_PORT`: `8250_pnp.c:470-472` sets
`UPF_FIXED_PORT` only for `CIR_PORT`; regular PNP ports get
`UPF_SKIP_TEST | UPF_BOOT_AUTOCONF` (`8250_pnp.c:461`) and
`8250_core.c:766` adds only `UPF_BOOT_AUTOCONF`. So step 3 applies on a
plain `-serial` QEMU guest:

```c
fd = open("/dev/ttyS0", O_RDWR);            // termios defaults to B9600
ioctl(fd, TIOCGSERIAL, &ss);                // round-trip current settings
ss.baud_base = 0x10000001;                  // CAP_SYS_ADMIN (guest root)
ioctl(fd, TIOCSSERIAL, &ss);                // uartclk silently becomes 16
// leave flags/custom_divisor unchanged: check_and_exit (serial_core.c:1014-1027)
// does not call set_termios here, so no crash yet
tcsetattr(fd, TCSANOW, B115200 termios);    // TCSETS with old=B9600 → div-by-zero
```

Verified by simulating the exact `uart_get_baud_rate` loop in Python:
`uartclk=16, min=0, max=1, new=115200, old=9600 → returns 0`;
`new=9600, old=None → 9600` (B0-rescue at `serial_core.c:521-522`), which is
why the second `TCSETS` with a previous termios is required.

### Proposed fix (not applied — read-only hunt)

- In `uart_set_info` (`serial_core.c:942-947`), validate before multiplying:
  reject `baud_base < 9600 || baud_base > UINT_MAX/16` (or
  `check_mul_overflow(baud_base, 16, &uartclk)`), for both the pre-check and
  the assignment at line 1001. Add the same upper bound to
  `serial8250_verify_port` (`8250_port.c:3190`) for defense in depth.
- Independently harden the core helpers so a 0 return can never reach a
  division: clip to `[min, max]` instead of `min+1`/`max-1`
  (`serial_core.c:543-546`) and/or guard `baud == 0` in `uart_get_divisor`
  (line 581) and `uart_update_timeout` (line 456).

Caveat honestly noted: requires CAP_SYS_ADMIN for the `baud_base` change
(`serial_core.c:948-956` rejects a changed `baud_base` for unprivileged
users). Root-triggerable kernel panics from ioctl input are still treated as
kernel bugs (syzbot runs root instances), hence 4/5 not 5/5.

---

## F2 — custom_divisor=0 / negative accepted verbatim, divisor latch 0 (2/5)

- `serial_core.c:959` (unprivileged path) and `serial_core.c:1004`
  (CAP_SYS_ADMIN path): `uport->custom_divisor = new_info->custom_divisor;`
  with **no validation**. `custom_divisor` is signed int in
  `serial_struct` (`uapi/linux/serial.h:27`) and unsigned int in
  `struct uart_port` (`include/linux/serial_core.h:580`), so `-1` becomes
  `0xffffffff`.
- `serial_core.c:578-579` (`uart_get_divisor`): if `baud == 38400` and
  `UPF_SPD_CUST`, returns `port->custom_divisor` verbatim.
- 8250: `8250_port.c:2554` → `serial8250_do_set_divisor` (`8250_port.c:2614`)
  → `serial_dl_write` truncated to 16 bits (`8250_port.c:351-355`).
  `custom_divisor=0` programs DLL/DLM = 0x0000.

Trigger (unprivileged, any user able to open the port, e.g. dialout):
`TIOCGSERIAL` round-trip, set `flags |= ASYNC_SPD_CUST (0x30)` (allowed —
`UPF_USR_MASK` includes `UPF_SPD_MASK`, `serial_core.h:555`),
`custom_divisor = 0`, `TIOCSSERIAL`, then `TCSETS` to B38400. The
`check_and_exit` path (`serial_core.c:1010-1027`) re-runs line settings
because SPD flags/custom divisor changed.

Impact is limited: divisor 0 is a defined 16550 encoding (divide-by-65536,
≈0.28 baud at 1843200 Hz) — TX effectively stalls rather than crashing on
QEMU-class hardware, and the DW 8250 variant overrides `get_divisor` and
ignores `custom_divisor` entirely. Hence 2/5: a real validation gap
(`uart_get_divisor` should clamp/reject 0, or `uart_set_info` should reject
`SPD_CUST` with `custom_divisor == 0`), but maintainers may reasonably call
divisor-0 hardware-defined behaviour. Not submitted as a standalone without
a QEMU observation of the stall.

---

## F3 — probe_baud() divide-by-zero: investigated, rejected as TIOC finalist (1/5)

`drivers/tty/serial/8250/8250_port.c:3583-3596`: `probe_baud()` returns
`(port->uartclk / 16) / quot` where `quot` is the raw DLL/DLM latch — zero
latch means division by zero. Reachable only via
`serial8250_console_setup(port, options=NULL, probe=true)`
(`8250_port.c:3631-3632`), which is only passed from
`univ8250_console_match` (`8250_core.c:513`) when the kernel command line is
`console=uart8250,io,0x3f8` with no trailing options
(`uart_parse_earlycon` sets `*options = NULL`, `serial_core.c:2200-2204`).
This is a boot-command-line trigger, not a `TIOC*` trigger, and depends on
the firmware/QEMU reset value of the divisor latch, which I could not
confirm read-only. A one-line `if (!quot) return 9600;` guard is obviously
correct hardening, but per the brief's TIOC/QEMU criterion it is **rejected
as a finalist** pending reproduction on QEMU with a zeroed latch.

---

## VT investigated — no finalist

- `vt_kmsg_redirect` signed-char truncation (`vt.c:3728-3735`):
  `TIOCL_SETKMSGREDIRECT` stores a signed `char` via `vt_kmsg_redirect(data)`.
  Negative values reach `vt_console_print` (`vt.c:3582-3584`) as
  `kmsg_console - 1`, but `vc_cons_allocated(unsigned int)` (`vt.c:1136-1139`)
  converts to a huge unsigned and bounds-checks `< MAX_NR_CONSOLES` → safe.
- `vc_do_resize` (`vt.c:1363`): `state.y > new_rows` copy-origin logic is
  off-by-one at `y == new_rows`, but `gotoxy` (`vt.c:1544-1573`) clamps the
  cursor; content-copy consequence only, no OOB.
- `con_font_set` (`vt.c:5075-5113`): width/height/charcount validated before
  `memdup_user`; `con_font_get` size (`vt.c:5058`) is driver-supplied.
- `console_callback`/`set_console` (`vt.c:3469-3524`) dereference
  `vc_cons[fg_console].d` under `console_lock`; fg console cannot be
  deallocated while fg (`vt_busy` gate in the ioctl layer) — invariant holds.

## Other candidates investigated and rejected on re-read

- `uart_get_lsr_info` NULL deref (`serial_core.c:1065-1084`): only caller is
  `uart_ioctl` (`serial_core.c:1603-1618`), which holds `port->mutex` and
  already NULL-checks `uart_port_check(state)` before dispatch. Not removable
  under that mutex.
- `rx_trig_bytes` sysfs NULL `state->uart_port` (`8250_port.c:3061-3127`):
  removal sets `uart_port = NULL` under `port->mutex`
  (`serial_core.c:3274-3277`) after `tty_port_unregister_device` removes the
  kernfs attributes; kernfs drain blocks new callbacks. No window found.
- RS485 sanitize RS422 early-return skips delay clamping/padding zeroing
  (`serial_core.c:1389-1392` vs 1416-1420): only drivers advertising
  `SER_RS485_MODE_RS422` reach it (keba/mxpcie/ni — `uart_check_rs485_flags`
  rejects it elsewhere, `serial_core.c:1330-1331`), and those drivers ignore
  the delay fields (e.g. `8250_ni.c:188-194` "delay_rts_* not supported").
  Cosmetic echo of padding/delays only; not QEMU-8250 reachable.
- `serial8250_em485_destroy` `hrtimer_cancel` under port lock
  (`8250_port.c:609-620`, called from `8250_core.c:950-953` and the
  `TIOCSRS485` config path): hrtimer callbacks take the same port lock
  (`8250_port.c:1361,1547`), so a cross-CPU concurrent timer could deadlock
  against `hrtimer_cancel`. However the QEMU PC 8250 has no em485 config
  (`TIOCSRS485` returns `-ENOTTY`), making it non-QEMU-feasible; noted here
  only, not scored.

---

## Duplicate gate (hard gate, per finalist)

All checks attempted 2026-12-14 via web. **Lore and PatchWork were
unreachable**: the `websearch` tool returned HTTP 402 for every query;
`webfetch` of `https://lore.kernel.org/all/?q=baud_base+overflow+serial_core+TIOCSSERIAL`
and of the PatchWork API (`https://patchwork.kernel.org/api/1.2/patches/?q=...`)
returned the Anubis bot check page; a real-browser (`browse`) navigation to
the same lore URL remained on the Anubis PoW page after an 8s wait (tab
closed). Bing searches ignored `site:` operators and returned irrelevant
results (e.g. "baud_base" matched Chrome Web Store help).

Queries attempted (websearch tool, all HTTP 402):
- `site:lore.kernel.org linux-serial TIOCSSERIAL baud_base overflow uartclk serial_core`
- `patchwork.kernel.org serial_core baud_base overflow TIOCSSERIAL`
- `syzbot serial_core uart_get_baud_rate division by zero TIOCSSERIAL`
- `site:lore.kernel.org "uart_get_baud_rate" "return 0" division zero`
- `site:lore.kernel.org custom_divisor zero serial8250 TIOCSSERIAL`
- `site:lore.kernel.org probe_baud serial8250 console divisor zero`
- `site:lore.kernel.org uart_sanitize_serial_rs485 RS422 delay patch`

Reachable check — syzbot: fetched `https://syzkaller.appspot.com/` (and the
`/search?q=uart_get_baud_rate` variant, whose parameter the dashboard
ignored, returning the open-bugs list). Grepped the full open-bugs listing
for `uart_get_baud|baud_base|probe_baud|custom_divisor|TIOCSSERIAL`: **no
matches**. A broader `serial|tty|uart|8250` grep found only unrelated open
titles (e.g. "inconsistent lock state in __serial8250_console_fifo_write",
KCSAN races in `serial8250_do_startup`/modem status) — none matching
F1/F2/F3. The syzbot *fixed*-bugs list was not searchable this way.

Verdicts: **F1 UNVERIFIED, F2 UNVERIFIED, F3 UNVERIFIED** — no duplicate was
identified in reachable sources, but lore/PatchWork could not be searched,
so none of these may be described as confirmed-unsubmitted. No finalist was
dropped as a duplicate on available evidence; re-run the lore/PatchWork
queries above before any submission.

## Verification performed

- Every cited file:line re-read after drafting (including the
  `8250_pnp.c:470-472` correction that stock QEMU `ttyS0` is not
  `UPF_FIXED_PORT`).
- Python simulation of `uart_get_baud_rate` (lines 508-548) with
  `uartclk=16, min=0, max=1`: `get_baud(115200, old=9600) = 0` (divisor
  division by `16*0`), while `get_baud(9600, old=None) = 9600`.
- No kernel build, QEMU run, or kernel modification performed (per brief);
  runtime reproduction on QEMU `ttyS0` with the F1 trigger above is the
  recommended next step before submission.
