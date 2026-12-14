# Netfilter hunt — findings (2026-12-14)

Scope audited (read-only): `linux/net/netfilter/` only — nfnetlink core and
batch handling, nf_tables core/API (`nf_tables_api.c`), conntrack core and
netlink glue, `nft_dynset.c`/`nft_compat.c`/other `nft_*` expressions,
and `xt_*`/`x_tables.c` (including the one in-scope compat handler,
`xt_limit.c` compat conversion). Header files were read only to confirm
struct layouts/limits for in-scope files; no finding is located in a
header, in `net/ipv4/netfilter/`, `net/ipv6/netfilter/`, ipset or ipvs.
Kernel tree HEAD `36727e33dc6a7655d52390afb22696a0b418d70c` (7.4-rc6,
shallow clone). Note: the working tree had unrelated pre-existing
modifications in `xt_DSCP.c`/`xt_HL.c`/`xt_RATEEST.c`/`xt_TCPMSS.c` and
uapi headers when this hunt started; those files were not used and were
not touched. No kernel files were modified; no build/run was performed.

Score = overall merger/confidence score out of 5, including proof
feasibility in QEMU.

## Duplicate-search gate (HARD GATE) — status for every finalist

All finalists below are **UNVERIFIED** for duplicates, because the
search services were unreachable from this environment:

- `websearch` (4 queries: nft_dynset size overflow, PatchWork
  `NFT_VALIDATE_DO` abort, syzbot `nft_dynset`/`nft_expr_clone`,
  synproxy wscale validation) — all failed `HTTP 402`.
- `lore.kernel.org/all/?q=...` and
  `patchwork.kernel.org/project/netfilter-devel/list/?q=nft_dynset`
  — returned an Anubis bot-wall ("Making sure you're not a bot!").
- syzbot dashboard was reachable: the netfilter subsystem page
  (`syzkaller.appspot.com/upstream/s/netfilter`) was read; its open
  bug titles (deadlocks in `get_epoll_tfile_raw_ptr`,
  `nf_tables_valid_genid`, `nfnetlink_rcv_msg`, conntrack cleanup
  warnings, RCU stalls, etc.) contain no title matching any finalist
  below. No targeted syzbot query by function name could be extracted.

Per instructions, unreachable => UNVERIFIED (not dropped). **Re-run
lore/PatchWork/syzbot searches for each title below before submitting
any of them.** No duplicate was confirmed for any finalist; F1's
original heap-overflow hypothesis was additionally refuted by local
analysis (see F1).

---

## F1. `nft_dynset` silently drops the TIMEOUT extension when earlier extensions push its offset past 255

Score: **2/5** (impact 2, code confidence 5 in the dropped-return,
reachability 2 — needs max-size key+data+expressions; proof 2) —
Duplicate: UNVERIFIED

Location: `net/netfilter/nft_dynset.c:319-329` (template construction
ignores every `nft_set_ext_add_length()` return), with the unchecked
helper at `nft_dynset.c:123-133`:

```c
319  nft_set_ext_prepare(&priv->tmpl);
320  nft_set_ext_add_length(&priv->tmpl, NFT_SET_EXT_KEY, set->klen);
321  if (set->flags & NFT_SET_MAP)
322      nft_set_ext_add_length(&priv->tmpl, NFT_SET_EXT_DATA, set->dlen);
323
324  if (priv->num_exprs)
325      nft_dynset_ext_add_expr(priv);
326
327  if (set->flags & NFT_SET_TIMEOUT &&
328      (timeout || READ_ONCE(set->timeout)))
329      nft_set_ext_add(&priv->tmpl, NFT_SET_EXT_TIMEOUT);
```

and `nft_dynset.c:125-132`: the expression-size accumulator is `u8 size`
fed to `nft_set_ext_add_length()`, whose return value is also ignored
(the helper is `void`).

Analysis: `nft_set_ext_add_length()` (include/net/netfilter/nf_tables.h,
`nft_set_ext_add_length`) fails with `-EINVAL` when the aligned running
offset exceeds `U8_MAX`, leaving that extension's offset `0` (i.e.
"does not exist"). Every other caller in `nf_tables_api.c` checks the
return (e.g. `err = nft_set_ext_add_length(...)` at
`nf_tables_api.c:7460,7471,7486,7544,7557`); `nft_dynset.c` is the only
file that ignores it (all four sites above).

Concrete reachable consequence (the initially suspected heap overflow
from the `u8 size` accumulator does **not** trigger today — see
"refuted" note below): with a MAP|TIMEOUT|EVAL set at the limits
`klen = dlen = NFT_DATA_VALUE_MAXLEN (64)`, two stateful element
expressions (`nft_limit` pkts, ops size 56 each — the largest
cloneable expressions), the template layout is ext header (~16) +
KEY 64 + DATA 64 + EXPRESSIONS 120 = 264, so the TIMEOUT extension at
line 329 is added at offset 264 > `U8_MAX`, fails, and is silently
dropped. Elements then created in the packet path by
`nft_dynset_new()` (`nft_dynset.c:69-78`, `nft_set_elem_init()` with
`priv->tmpl`) have **no TIMEOUT extension**: `nft_set_elem_init()`
only stamps timeout/expiration `if (nft_set_ext_exists(ext,
NFT_SET_EXT_TIMEOUT))` (`nf_tables_api.c:6851-6858`). Such
dynset-added elements never expire (the GC/expiry paths key off that
extension), while elements added through the netlink set-elem path —
whose template adds TIMEOUT *before* EXPRESSIONS
(`nf_tables_api.c:7476-7490`) and checks returns — expire normally.
The set therefore fills with permanent entries until `set->size`
makes `nft_dynset_new()` fail (`nft_dynset.c:65`), silently changing
the configured timeout semantics for exactly the dynset-created
entries.

Refuted overflow variant (recorded to avoid a false claim): the `u8
size` accumulator at `nft_dynset.c:125` cannot wrap into an undersized
allocation today, because `nft_dynset_expr_setup()` clones via
`nft_expr_clone()` (`nft_dynset.c:41-46`), which rejects expression
types without a `.clone` callback before copying anything
(`nf_tables_api.c:3742-3745`). The only cloneable types are counter,
connlimit, last, limit and quota, whose ops sizes sum to at most
~112 bytes for `NFT_SET_EXPR_MAX` (2) expressions; combined with
`klen,dlen ≤ 64` the EXPRESSIONS offset (≤144) and length (≤120)
always fit. Compat (`xt_*`) expressions have no `.clone`, so the
large-expression overflow does not occur.

Trigger: CAP_NET_ADMIN in a netns; create a hash/rhash set with
flags MAP|TIMEOUT|EVAL, key length 64, data length 64, a timeout; add
a rule `dynset add @set { <64-byte key> } <64-byte data> timeout …
expr { limit rate … packets, limit rate … packets }` (raw netlink
with two limit expressions; the rule must first store 128 bytes into
registers so the dynset register loads validate). Send one matching
packet — the created element has no timeout extension (observable via
`nft list set` element expiry dump / non-expiry), unlike an identical
element added with `add element`.

Proof feasibility (2/5): QEMU VM, raw-netlink or nft-batch crafted
ruleset as above, KASAN not needed — proof is the missing expiry on
dynset-added elements after the set timeout elapses (and
`ct->ext` offset dump via a small debug hook if desired). Crafting
the 64+64-byte key/data dynset rule is fiddly, hence 2/5.

Suggested fix direction: make `nft_dynset_ext_add_expr()` return the
`nft_set_ext_add_length()` result, use a wider accumulator, and check
all four template-build returns in `nft_dynset_init()` (fail rule
creation instead of silently building a short template); optionally
add TIMEOUT before EXPRESSIONS in the dynset template to match the
netlink set-elem path.

## F2. Failed validation leaves `nft_net->validate_state == DO`; new tables inherit it and get quadratic per-rule validation

Score: **3/5** (impact 3, code confidence 4, proof 3) — Duplicate:
UNVERIFIED

Location: `net/netfilter/nf_tables_api.c:11005-11008` (commit sets
DO on validation failure), `:11261` (only successful commit resets
it to SKIP), `:11544-11549` (`nf_tables_abort()` resets per-table
state on `NFNL_ABORT_NONE` but never `nft_net->validate_state`),
inheritance at `:1657`, immediate-validation consumers at
`:4563-4564` and `:7750-7751`.

```c
11005  if (nf_tables_validate(net) < 0) {
11006      nft_net->validate_state = NFT_VALIDATE_DO;
11007      return -EAGAIN;
```
```c
11544  if (action == NFNL_ABORT_NONE) {
11547      list_for_each_entry(table, &nft_net->tables, list)
11548          table->validate_state = NFT_VALIDATE_SKIP;
11549  }   /* nft_net->validate_state untouched */
```

Analysis: the deferred-validation state machine is: SKIP (idle) →
NEED (batch touched a validating expression, marked at
`nf_tables_api.c:4503-4504` for newrule and `:7540-7541` for verdict
seteems) → DO (validate at commit, `nf_tables_validate()` at
`:10169-10191`) → SKIP. A validation failure at commit sets
`nft_net->validate_state = DO` and returns `-EAGAIN` so nfnetlink
aborts with `NFNL_ABORT_AUTOLOAD`, autoloads modules and replays the
batch. If the failure is permanent (e.g. a jump loop), the replay
fails again — now via immediate validation in the DO table — and the
batch ends in `NFNL_ABORT_NONE`. That abort resets every *existing*
table to SKIP (`:11547-11548`) but leaves `nft_net->validate_state ==
DO`. The only remaining reset is a successful commit (`:11261`).

Consequence: the next table created in this netns inherits DO
(`table->validate_state = nft_net->validate_state`, `:1657`). For
such a table, *every* `nf_tables_newrule()` ends with
`if (table->validate_state == NFT_VALIDATE_DO) return
nft_table_validate(net, table);` (`:4563-4564`) and every
`nf_tables_newsetelem()` likewise (`:7750-7751`) — i.e. a full
whole-table validation per added rule/setelem while holding
`commit_mutex`, reintroducing exactly the quadratic behaviour the
deferred NEED/DO scheme exists to avoid. This persists across any
number of subsequently *aborted* batches (each abort-NONE again
leaves the pernet flag DO); only a successful commit clears it. A
CAP_NET_ADMIN user in the netns can therefore: (1) submit a batch
that fails validation (jump loop) to latch DO, then (2) repeatedly
submit large aborted batches that create a fresh table and thousands
of rules, burning O(n²) CPU inside `commit_mutex` (blocking all
other nftables control-plane work in the netns) before the batch is
rolled back. Existing tables are unaffected (they were reset to
SKIP), which is why this is easy to miss.

Proof feasibility (3/5): QEMU VM — perform (1) with a self-jump rule
batch, then time a batch creating a new table + N rules + a trailing
invalid message (forcing abort) for increasing N; the DO-inheriting
table shows quadratic wall time vs. a linear baseline in a fresh
netns. Also directly observable: after the failed-validation batch,
a debug print of `nft_net->validate_state` / new table state.

Suggested fix direction: reset `nft_net->validate_state =
NFT_VALIDATE_SKIP` in `nf_tables_abort()` alongside the per-table
reset for `NFNL_ABORT_NONE` (and consider the AUTOLOAD path, where
replay re-derives NEED from the replayed messages anyway).

## F3. xt SYNPROXY accepts `wscale > 14`; core encodes it into the TCP window-scale option and timestamp cookie

Score: **2/5** (impact 2, code confidence 4, proof 3) — Duplicate:
UNVERIFIED

Location: `net/netfilter/nf_synproxy_core.c:162-164`
(`synproxy_init_timestamp_cookie()`), consumer at
`nf_synproxy_core.c:149-153` (`synproxy_build_options()`).

```c
162  if (opts->options & NF_SYNPROXY_OPT_WSCALE) {
163      opts->tsval |= opts->wscale;
164      opts->wscale = info->wscale;   /* user-supplied __u8, unchecked */
```

Analysis: `info->wscale` is a user-controlled `__u8`
(`include/uapi/linux/netfilter/nf_synproxy.h:15-19`). The nftables
front-end caps it correctly (`NLA_POLICY_MAX(NLA_U8, TCP_MAX_WSCALE)`
at `nft_synproxy.c:20`), and the core caps the *peer's* window scale
at `TCP_MAX_WSCALE` (14) when parsing options
(`nf_synproxy_core.c:74-76`). But the legacy xt target's checkentry
(`ipt_SYNPROXY.c:64-85`, `ip6t_SYNPROXY.c` equivalent — read only as
the entry path) performs no wscale validation, and the exported core
helper above copies the byte verbatim. On a client SYN carrying
timestamp+window-scale options, the emitted SYNACK therefore
contains a window-scale option byte of up to 255 (protocol-invalid;
peers cap at 14, so the *effective* scaling differs from what the
cookie encodes), and `opts->tsval |= opts->wscale` (line 163) also
pollutes bits 6–7 of the timestamp cookie with the high bits of the
user byte, desynchronising the cookie reconstruction
(`nf_synproxy_core.c:179` extracts only the low 4 bits). The
connection either fails or ends up with inconsistent window scaling
between the SYNACK option and the cookie-derived state. No memory
error: the later window shifts (`nf_synproxy_core.c:615,1052`) use
the cookie-reconstructed scale (≤15), not `info->wscale`.

Trigger: CAP_NET_ADMIN; install xt SYNPROXY in prerouting with
`--wscale 200` (iptables target info `wscale=200`, options including
TIMESTAMP|WSCALE); send a TCP SYN with window-scale + timestamp
options; inspect the SYNACK window-scale option byte (200) and
whether the handshake completes with consistent scaling.

Proof feasibility (3/5): QEMU VM with a raw-packet sender (scapy or
a small C program) behind the SYNPROXY rule, tcpdump on the VM
side; deterministic observation of the invalid option byte. No
crash expected, hence the low score.

Suggested fix direction: cap/validate in the core
(`synproxy_init_timestamp_cookie()`: `min(info->wscale,
TCP_MAX_WSCALE)`, mirroring `nf_synproxy_core.c:75-76`) and/or
reject `wscale > TCP_MAX_WSCALE` in the xt checkentry functions so
both front-ends behave like nft_synproxy.

## F4. `xt_cluster` accepts `total_nodes == 0` and shifts a signed 1 by a hash that can be 31

Score: **2/5** (impact 1, code confidence 5 in the arithmetic,
reachability 3; proof 3) — Duplicate: UNVERIFIED

Location: `net/netfilter/xt_cluster.c:127-135`
(`xt_cluster_mt_checkentry()`), `:118` (`1 << hash`), `:56`
(`reciprocal_scale(hash, info->total_nodes)`).

Analysis: checkentry rejects only `total_nodes >
XT_CLUSTER_NODES_MAX` (32) and `node_mask >= (1ULL <<
total_nodes)`. `total_nodes == 0` passes both (`node_mask` must then
be 0), yet 0 is not a meaningful node count: the match then always
hashes via `reciprocal_scale(x, 0) == 0` (include/linux/math.h
multiplies by the endpoint, so no divide-by-zero — silently wrong
matching instead of `-EINVAL` at rule creation). Separately, with
`total_nodes == 32`, `xt_cluster_hash()` can return 31
(`reciprocal_scale` range), and line 118 computes `(1 << hash)` with
a signed `int` 1 — shifting into the sign bit is undefined
behaviour (UBSAN: "left shift of 1 by 31 places cannot be
represented in type 'int'"), currently benign on x86/arm64 in
practice because the result is then ANDed with the `__u32`
`node_mask`, but it is exactly the kind of UB the kernel builds
flag.

Trigger: CAP_NET_ADMIN; `iptables -A INPUT -m cluster --cluster-total-nodes 0
--cluster-hash-seed …` is accepted (with `--cluster-canary` mask 0);
and with `--cluster-total-nodes 32`, a packet whose conntrack hash
scales to 31 trips UBSAN at `xt_cluster.c:118`.

Proof feasibility (3/5): QEMU VM, `CONFIG_UBSAN` kernel: total=0
acceptance is a one-liner observable in `iptables -S`; the UB
needs a hash-31 packet (seed search offline against the same
jhash/reciprocal computation — doable, hence not higher).

Suggested fix direction: reject `total_nodes == 0` in checkentry
(-EINVAL) and use `1U << hash` (or `1ULL << hash` masked to
`node_mask`) at `xt_cluster.c:118`.

## F5. `nft_limit` byte-mode evaluates `nsecs * skb->len` without overflow check

Score: **2/5** (impact 1, code confidence 5 in the arithmetic,
reachability 1 — needs raw-netlink unit values far outside nft CLI
range; proof 4) — Duplicate: UNVERIFIED

Location: `net/netfilter/nft_limit.c:253`
(`nft_limit_bytes_eval()`), contrasted with the checked init-time
multiplications at `nft_limit.c:73,82,88,97`.

```c
253  u64 cost = div64_u64(priv->nsecs * pkt->skb->len, priv->rate);
```

Analysis: init carefully checks `unit * NSEC_PER_SEC` (`nsecs`),
`rate + burst`, and `nsecs * (rate+burst)` for overflow, but the
per-packet cost recomputes `nsecs * skb->len` in plain `u64`. With a
raw-netlink rule whose `unit` is ~10¹⁰ seconds and `rate` chosen so
`tokens_max` stays finite, `nsecs * len` wraps for ordinary
1500-byte packets and the byte limit silently admits (or drops) the
wrong amount — the token bucket no longer implements the configured
rate. The packet-mode sibling precomputes `cost = nsecs / rate` once
at init (`nft_limit.c:206`) and is unaffected; the byte mode could do
the same decomposition (`(nsecs/rate)*len + (nsecs%rate)*len/rate`)
or use a checked multiply. nft CLI units (day = 86400 s) cannot
reach the wrap, so this is a raw-netlink robustness gap in the same
class as the init-side checks the authors already added.

Proof feasibility (4/5): QEMU VM, raw-netlink batch creating a
bytes-limit rule with the parameters above, then send a counted
number of fixed-size packets and compare admitted vs. configured
rate — deterministic arithmetic, no fuzzing needed.

Suggested fix direction: compute the per-packet cost overflow-safely
in `nft_limit_bytes_eval()` (e.g. `div64_u64` on a decomposition, or
`check_mul_overflow` at init bounding `nsecs` by `U64_MAX /
max_skb_len`… simplest: precompute `nsecs/rate` and the remainder at
init like the pkts path).

---

## Areas examined and NOT promoted (with reasons)

- **`nft_dynset` heap overflow via large compat expressions:**
  refuted — compat match/target ops have no `.clone`, and
  `nft_expr_clone()` (`nf_tables_api.c:3742-3745`) fails before
  copying; the only cloneable types are small (see F1). The `u8`
  accumulator at `nft_dynset.c:125` and ignored
  `nft_set_ext_add_length()` returns remain latent fragility, hence
  F1 is limited to the reachable TIMEOUT-drop consequence.
- **Deferred-validation marking completeness** (`nf_tables_api.c:
  4503-4504, 7540-7541, 7750, 10169-10191`): rules with validating
  expressions mark NEED in newrule; verdict seteems mark NEED when
  the set is MAP-bound, and a later lookup rule marks NEED itself;
  dynset cannot bind verdict sets (`nft_dynset.c:237-238,244-245`).
  No unmarked path to an invalid ruleset was found. Set-element
  *expressions* are never passed through `ops->validate` anywhere
  (only rule exprs are, at `nf_tables_api.c:4249`), but that is
  pre-existing behaviour, the dataplane jump stack bounds loops,
  and several validators would dereference a NULL `ctx->chain` in
  the setelem context — not promoted without a concrete
  memory-safety impact.
- **`nft_chain_validate()` vstate caching** (`nf_tables_api.c:
  126-146, 4184-4205, 4216-4259`): the shared `depth` across
  hook/type masks was analysed for a cross-hook false-pass; a
  successful validation at the deepest level bounds the jump-graph
  depth independently of hook, and hook-specific checks are
  re-run per hook bit. No bypass constructed.
- **`nf_ct_destroy_timeout()` double decrement**
  (`nf_conntrack_timeout.c:157-162`): looks like a double put, but
  it balances exactly: `nf_ct_set_timeout()` takes two refs
  (find_get at `nfnetlink_cttimeout.c:514-517` plus ext_add's
  `refcount_inc_not_zero` in nf_conntrack_timeout.h:83) and one
  module reference; destroy drops ref+module via `timeout_put` and
  the second ref via the explicit decrement. Its only caller is
  `xt_CT` destroy for templates created that way. Not a bug.
- **ctnetlink create/change refcounts** (`nf_conntrack_netlink.c:
  2254-2512, 3673-3716`): helper `ct_refcnt` inc/release, master
  `nf_ct_put` on error paths (`:2406-2413`), expect
  alloc/related/put pairing in glue and create paths all balance;
  `nf_ct_expect_alloc()` intentionally does not take a master ref
  (expectations are killed with the master). The GFP_ATOMIC
  extension adds at `:2333-2338` ignore failure but every consumer
  NULL-checks, and labels failure is swallowed by the caller at
  `:2471-2473` — silent degradation under memory pressure only.
- **`nft_compat` match/target init** (`nft_compat.c:258-306,
  536-587, 837-980`): select-ops rejects `nla_len < targetsize/
  matchsize` before `*_compat_from_user()` copies `targetsize/
  matchsize` bytes, and `xt_check_target_common`/
  `xt_check_match_common` (`x_tables.c:1050-1099, 483-536`) enforce
  the aligned size. Large-match init failure frees `priv->info`
  without calling xt destroy — a leak at most (checkentry
  implementations clean up their own partial state). Compat
  `validate` passing proto=0 is harmless because `xt_check_match`
  at init already enforced the real proto.
- **xtables compat translation** (`x_tables.c:790-917, 1216-1275`):
  `xt_compat_match_from_user`/`xt_compat_target_from_user` memcpy
  lengths derive from user `match_size`/`target_size`, but every
  caller path validates via `xt_compat_check_entry_offsets()` →
  `xt_check_entry_match()` (minimum size, sum ≤ target offset)
  first. The only in-scope compat handler, `xt_limit`
  (`xt_limit.c:143-185`), converts sizes correctly and its
  checkentry overwrites the user-supplied master/prev fields.
  `xt_copy_counters()` (`x_tables.c:1142-1214`) compares the
  `num_counters`-derived size against the remaining user length
  before allocating.
- **nfnetlink batch replay** (`nfnetlink.c:369-606`): single
  (non-batch) nftables messages are rejected by the `NFNL_CB_BATCH`
  default case in `nfnetlink_rcv_msg()` (`nfnetlink.c:303-307`);
  commit-time `-EAGAIN` replay, abort-VALIDATE replay and error-list
  handling were traced — permanent validation failures terminate
  via the FAILURE→abort-NONE path (this tracing is what produced
  F2's stale-DO side effect). Error `nlh` pointers into the cloned
  skb stay alive until delivery.
- **Truncation audit of `nft_*` init functions:** direct
  `priv->u8/u16 = nla_get_be32/16(...)` assignments (payload len,
  tproxy family, fwd nfproto, redir flags, queue numbers, ct
  expect fields) are all covered by `NLA_POLICY_MAX`/`_MASK`
  policies or `nft_parse_u32_check()`; division/modulo/shift-by-user
  -field sites (numgen/hash modulus, queue totals, bitwise shift
  1..31 at `nft_bitwise.c:203-207`, synproxy peer wscale cap,
  tcp window-scale cap at `nf_conntrack_proto_tcp.c:379-380`,
  OSF modulo at `nfnetlink_osf.c:307-309`) are validated at init.
  `nft_limit` unit==0 (tokens==0, limit never/always triggers) was
  noted but left unpromoted: it is a pure misconfiguration semantic
  with no arithmetic hazard, unlike F5.
- **`xt_hashlimit`/`xt_recent`/`xt_IDLETIMER` lifetimes:** hashlimit
  mask lengths are capped at checkentry (`xt_hashlimit.c:862-868`)
  before the `32-l` shift in `maskl()`; recent table lookup in
  destroy is safe under netns teardown ordering handled at
  `xt_recent.c:651-664`; IDLETIMER refcnt/sysfs/timer teardown
  (`xt_IDLETIMER.c:395-439`) synchronises timer, work and sysfs
  removal in an order that prevents the show/work callbacks from
  touching freed state.
- **SCTP/TCP conntrack option parsing:**
  `for_each_sctp_chunk` progress and `skb_header_pointer` bounds
  hold after `do_basic_checks()`; INIT-tag reads past a short chunk
  stay within the skb (wrong vtag, not OOB). TCP option parsing
  (`tcp_options`/`tcp_sack`) is only reached after `tcp_error()`
  rejects `doff*4 < 20`, and its `opsize` checks keep reads inside
  the option area.
