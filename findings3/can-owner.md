# PF_CAN proto_ops `.owner` — verification (kproof, 2026-12-11)

Prior candidate: `findings2/can-hunt.md` §1 ("all four PF_CAN proto_ops lack
`.owner`, so `rmmod can_raw` with an open socket succeeds and later socket
calls jump into freed module text").

## Verdict: DROP — false positive, not a bug in this tree

The four `proto_ops` indeed lack `.owner`, but the prior trace missed the
second, independent pin that already holds the protocol module for the life
of every CAN socket: `sk_prot_alloc()` takes `try_module_get(prot->owner)`
(net/core/sock.c:2289) on the `struct proto` that `can_create()` passes to
`sk_alloc()`, and `sk_prot_free()` releases it (net/core/sock.c:2323). Each
of raw/bcm/isotp/j1939 defines that `struct proto` **in the same module**
with `.owner = THIS_MODULE`. So with `CONFIG_CAN_*=m` and a socket open,
the module refcount is 1, `rmmod` fails, and the freed-text scenario is
unreachable. Adding `.owner` to `proto_ops` would only double-pin
(refcount 2/socket) — harmless and conventional in some protocols, but not
a security fix and not worth filing as one (see §4).

Tree: `linux/Makefile` VERSION=7, PATCHLEVEL=4, EXTRAVERSION=-rc6.
Static audit only; kernel was not built or run.

## 1. Duplicate check (done first) — no existing patch found

- Web search (lore "proto_ops owner CAN", patchwork `can_raw` owner, syzbot
  can_raw module): the search tool returned HTTP 402 for all queries —
  no result either way.
- Lore: `https://lore.kernel.org/netdev/?q=can_raw+owner` — Anubis bot wall.
- Patchwork: `https://patchwork.kernel.org/project/linux-can/list/` and
  `https://patchwork.kernel.org/api/patches/?q=can_raw+owner` — Anubis bot wall.
- Syzbot (accessible): `https://syzkaller.appspot.com/upstream/s/can`
  (open can-subsystem bugs: `__netif_receive_skb_core` WARNING,
  `j1939_netdev_start` leak, `rtnl_net_dev_lock` deadlock,
  `unregister_netdevice: waiting for DEV to become free`) and
  `https://syzkaller.appspot.com/upstream/fixed?label=subsystems%3Acan`
  (59 fixed; titles scanned, nearest are e.g. the old `raw_release` UAF
  lockdep fix `11c9027c983e`). No proto_ops-owner / module-unload bug.
  Expected: syzbot kernels are built-in (`=y`), where unload is impossible.
- Upstream master still has the same omission (i.e. unfixed upstream, but
  also — per §2 — not exploitable):
  `https://raw.githubusercontent.com/torvalds/linux/master/net/can/raw.c`
  fetched 2026-12-11, `raw_ops` has no `.owner`.

Limits: lore/Patchwork content could not be searched from here (Anubis/402),
so "no patch ever posted" is not proven. It does not matter: the claim is
refuted mechanistically below, which is stronger than a duplicate check.

## 2. Re-verification: enumeration and the module-holding trace

### 2.1 All PF_CAN `proto_ops` — exactly four, none sets `.owner`

`grep proto_ops net/can/**` finds only these four socket ops tables
(first field is `.family`; `.owner` is `struct proto_ops` field 2,
include/linux/net.h:236-238):

| Socket | `proto_ops` site | fields | Adjacent `struct proto` (same file/module) | `can_proto` link |
|---|---|---|---|---|
| CAN_RAW | `net/can/raw.c:1127-1145` `raw_ops` | family PF_CAN, release/bind/getname/poll/ioctl/setsockopt/getsockopt_iter/sendmsg/recvmsg — **no `.owner`** | `raw_proto` raw.c:1147-1152, `.owner = THIS_MODULE` (1149) | `raw_can_proto` raw.c:1154-1159 |
| CAN_BCM | `net/can/bcm.c:2140-2156` `bcm_ops` | family PF_CAN, release/connect/sendmsg/recvmsg/… — **no `.owner`** | `bcm_proto` bcm.c:2158-2163, `.owner=THIS_MODULE` (2160) | `bcm_can_proto` bcm.c:2165-2170 |
| CAN_ISOTP | `net/can/isotp.c:2085-2103` `isotp_ops` | family PF_CAN, release/bind/poll/setsockopt/getsockopt/sendmsg/recvmsg — **no `.owner`** | `isotp_proto` isotp.c:2105-2110, `.owner=THIS_MODULE` (2107) | `isotp_can_proto` isotp.c:2112-2117 |
| CAN_J1939 | `net/can/j1939/socket.c:1375-1392` `j1939_ops` | family PF_CAN, release/bind/connect/setsockopt/getsockopt/sendmsg/recvmsg — **no `.owner`** | `j1939_proto` socket.c:1394-1399, `.owner=THIS_MODULE` (1396) | `j1939_can_proto` socket.c:1401-1406 |

Prior candidate's line numbers were exact. What it missed: the
`.owner = THIS_MODULE` hits in those same files are in the neighbouring
`struct proto`, and that one is load-bearing (§2.3). `struct can_proto`
(include/linux/can/core.h:31-36) has no owner field; it just pairs
`ops`+`prot`.

can-gw is **not** a fifth socket protocol: `net/can/gw.c` defines no
`proto_ops` at all (it is rtnetlink-configured forwarding;
`cangw_pernet_exit_batch` gw.c:1295-1302 removes all jobs, and its rtnl
handlers already carry `.owner`, gw.c:1309-1316). Modules per
`net/can/Makefile:6-22`: `can.ko` (af_can), `can-raw.ko`, `can-bcm.ko`,
`can-isotp.ko`, `can-j1939.ko` (multi-object, j1939/Makefile:3-10).

### 2.2 `__sock_create` pinning (net/socket.c) — as the prior candidate said

- `pf = net_families[family]`; `try_module_get(pf->owner)` before
  `pf->create(...)` (net/socket.c:1663-1679) — pins the *family* module
  (af_can's `can_family_ops.owner`, af_can.c:896-900) only for the create call.
- After create succeeds: `if (!try_module_get(sock->ops->owner)) goto
  out_module_busy;` (net/socket.c:1694-1695), then `module_put(pf->owner)`
  (1701). Released for a socket's life in `__sock_release()`:
  `owner = ops->owner; ops->release(sock); …; module_put(owner)`
  (net/socket.c:726-741).
- With `ops->owner == NULL` this is a no-op success:
  `try_module_get(NULL)` returns true without touching a refcount
  (kernel/module/main.c:947-960; stub at include/linux/module.h:722-725).

So far the prior candidate is right. It is just not the only pin.

### 2.3 The pin it missed: `struct proto.owner` in `sk_prot_alloc`/`sk_prot_free`

`can_create()` (net/can/af_can.c:114-182):

```c
cp = can_get_proto(protocol);            // +1 on cp->prot->owner (af_can.c:96-107)
...
sock->ops = cp->ops;                     // af_can.c:156
sk = sk_alloc(net, PF_CAN, GFP_KERNEL, cp->prot, kern);   // af_can.c:158
...
errout:
        can_put_proto(cp);               // -1 on cp->prot->owner (af_can.c:109-112,180)
```

- `sk_alloc()` → `sk_prot_alloc(prot, …)` (net/core/sock.c:2339), which does
  `if (!try_module_get(prot->owner)) goto out_free_sec;` (sock.c:2289-2290)
  and records `sk->sk_prot = sk->sk_prot_creator = prot` (sock.c:2346).
  For CAN, `prot` is the protocol's own `struct proto` with
  `.owner = THIS_MODULE` (table in §2.1) — **same .ko as the `proto_ops`**.
- Release: `__sk_destruct()` calls the protocol `sk_destruct`
  (e.g. `raw_sock_destruct` raw.c:425, `isotp_sock_destruct` isotp.c:2058,
  `j1939_sk_sock_destruct` socket.c:422, default `can_sock_destruct`
  af_can.c:165 for BCM) and then unconditionally
  `sk_prot_free(sk->sk_prot_creator, sk)` (net/core/sock.c:2387-2388,2422),
  which ends with `module_put(owner)` (sock.c:2305-2324).

Net accounting per open CAN socket (`=m`): `can_get_proto` +1 during
create, `sk_alloc` +1 retained, `can_put_proto` −1, `__sock_create` ops pin
+0 (NULL), family pin +1 then −1 around create. **Refcount held: 1, for the
whole socket lifetime, with no gap** (lookup pin overlaps the alloc pin;
family pin covers the outer create call). `rmmod` therefore hits
`try_stop_module()`: `try_release_module_ref() != 0` → `-EWOULDBLOCK`
(kernel/module/main.c:770-791); `free_module()`/`execmem_free`
(main.c:1429-1476) is never reached while a socket exists. `close()` →
`__sock_release` → `ops->release` (module still pinned by prot) →
`sock_put` → destruct → `sk_prot_free` drops the last pin. Balanced.

## 3. Crash determinism and the refcnt checker — premise inverted

Hypothetically (if a pin *were* missing): module text/data are freed with
`execmem_free()` (kernel/module/main.c:1406,1475), i.e. unmapped, so the
next `sock->ops->sendmsg` dereference/call would #PF ("BUG: unable to
handle page fault") if issued before the VA is reused; after reuse by
another module/vmalloc allocation it would execute foreign code — flaky
signature either way. **This is unreachable for PF_CAN sockets** because
unload is blocked while any socket exists (§2.3); there is no ordering a
guest can drive to it, short of `rmmod -f` (CONFIG_MODULE_FORCE_UNLOAD),
which intentionally defeats all refcounting for every protocol.

Preferred checker, corrected:
`/sys/module/<mod>/refcnt` is `module_refcount()` (kernel/module/main.c:
807-810, exposed at 929-936). Expected on the **unpatched** kernel:

- module loaded, no socket: `0`
- one open CAN_RAW/BCM/ISOTP/J1939 socket (`can_raw`/`can_bcm`/
  `can_isotp`/`can_j1939`): **`1`** (via `prot->owner`, not 0)
- after `close()`: back to `0`; `rmmod` succeeds only then

So the proposed CI assertion "refcnt stays 0 with open socket (baseline)
vs 1 (patched)" would produce a false alarm on baseline-broken logic:
baseline already reads 1, and actually *passes* the safety property. If
`.owner` were added to `proto_ops`, the reading would become 2 — the
patch would be detectable, but as a no-op double-pin, not a fix. A
correct regression test asserts refcnt==1 (or `rmmod` fails with the
socket open, succeeds after close); it passes today, hence no CI case
is warranted for this candidate.

## 4. Fix

No fix required. For completeness, the exact sites a convention-only
patch would touch (insert `.owner = THIS_MODULE,` right after `.family`,
mirroring many other protocols that set both pins):

- `net/can/raw.c:1128` in `raw_ops` (1127-1145)
- `net/can/bcm.c:2141` in `bcm_ops` (2140-2156)
- `net/can/isotp.c:2086` in `isotp_ops` (2085-2103)
- `net/can/j1939/socket.c:1376` in `j1939_ops` (1375-1392)

Mechanically safe (get net/socket.c:1694, put net/socket.c:740; balanced
against the existing prot pin at sock.c:2289/2323), but functionally a
no-op: same module, already pinned, refcount 1→2. Recommendation: **do
not submit as a UAF/security fix**; at most a cleanup, likely to be
rejected as churn. Scope exclusions, justified: only `proto_ops` is ever
consulted by `__sock_create`/`__sock_release` for the ops pin, and only
per-socket `struct proto` by `sk_prot_alloc` — `can_family_ops`
(af_can.c:896-900, already `.owner`), gw's rtnl handlers (already
`.owner`), and J1939 *transport* internals (no `proto_ops` struct exists;
same `can-j1939.ko`, lifetimes tied to sk/priv refs) need nothing.

## 5. Configs / CI adaptation

`CAN`, `CAN_RAW`, `CAN_BCM`, `CAN_GW`, `CAN_ISOTP` are tristate
(net/can/Kconfig:6,24,34,46,59), `CAN_J1939` tristate (j1939/Kconfig:6-8).
With `=y`, `THIS_MODULE` is NULL, unload is impossible, and both pins are
no-ops — the candidate's entire premise needs `=m`. The current harness
builds bzImage only, no `modules_install`, guest loads no modules
(ci/scripts/build-kernel.sh:11,105-108; ci/README.md:46), so a modular
test would additionally need `CONFIG_CAN=m CONFIG_CAN_RAW=m
CONFIG_CAN_BCM=m CONFIG_CAN_ISOTP=m CONFIG_CAN_J1939=m` (+`CONFIG_VCAN=m`
for a bind target), building the module targets, and copying the `.ko`
files into the initramfs for `insmod`. Not worth doing: the expected
outcome on today's kernel is pass (refcnt 1/socket, `rmmod` refused),
which closes the candidate rather than opening a CI case.

Confidence: high (mechanism read end-to-end in tree; no runtime test run,
per read-only/no-build constraints).
