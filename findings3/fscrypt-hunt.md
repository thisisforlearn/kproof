# fscrypt broad hunt — fs/crypto keyring / fname / policy / inode-context parsers

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux` (read-only review, no build/run).
Scope read in full: `fs/crypto/keyring.c`, `fname.c`, `policy.c`, `hooks.c`,
`keysetup.c`, `keysetup_v1.c`, `crypto.c`, `fscrypt_private.h`,
`include/uapi/linux/fscrypt.h`, `include/linux/fscrypt.h`. Note: this tree has
no `fs/crypto/inode.c`/`policies.c`; the iget/setup path is in `keysetup.c`
(`fscrypt_get_encryption_info`) and policy parsing in `policy.c`. Minimal
read-only checks of FS `get_context` callbacks (ext4/f2fs/ceph/ubifs) and
keys-core locking were done only to test hypotheses below.

Duplicate-check limitation (applies to every candidate): external lore/syzbot
verification was attempted 2026-12-11 — web search returned HTTP 402 and
lore.kernel.org/git.kernel.org returned an Anubis bot-wall; the local repo is
a shallow single commit (`36727e33d`), so no history search is possible.
"No duplicate found" below means *none found in-tree*; external duplicate
status is **unverified**, not confirmed novel. Mergeability scale: 1 = likely
rejected/stale, 5 = trivial accept.

## Candidates (ranked)

### C1. `add_existing_master_key()` charges a user quota claim to a dying key on the KEY_DEAD path

- **Where:** `fs/crypto/keyring.c:470-503` (`add_existing_master_key`),
  `fs/crypto/keyring.c:505-541` (`do_add_master_key`),
  `fs/crypto/keyring.c:84-127` (`fscrypt_put_master_key_activeref`).
- **Bug:** for v2 identifier keys the user claim (`add_master_key_user`, which
  allocates+links a `.fscrypt` quota key) is added *before* the revive check.
  If `!mk_present` and `refcount_inc_not_zero(&mk->mk_active_refs)` fails
  (raced with last active-ref drop), it returns `KEY_DEAD` — leaving the new
  quota claim on the dead `mk`. The caller then creates a *new* `mk` (charging
  quota again) and only afterwards drops its structural ref on the old `mk`,
  which is what finally clears the stale claim. At the user's key-quota edge
  the second `add_master_key_user()` in `add_new_master_key()` can fail with
  `-EDQUOT` purely because of the claim leaked onto the dying entry, and the
  failed add leaves that claim behind until the old struct is freed.
  Secondary smell in the same function: if the user is already present it
  returns 0 without reviving an incompletely-removed key; that relies on an
  invariant (present ⇒ users imply present) that this very path can break.
- **Trigger sketch (concurrent, guest):** thread A opens a decrypted file
  (inode holds last active ref beyond present-ref); thread B
  `FS_IOC_REMOVE_ENCRYPTION_KEY` (key incompletely removed, active=1);
  thread C loops `FS_IOC_ADD_ENCRYPTION_KEY` (same raw v2 key) while thread A
  repeatedly closes/evicts the last inode so B's `put_master_key_activeref`
  races C between `refcount_dec_and_test` (`keyring.c:89`) and `hlist_del_rcu`
  (`keyring.c:100`). Preemption in that window makes KEY_DEAD reachable.
  Fill user's keyring quota to the edge first for the `-EDQUOT` variant.
- **Signature:** no crash/KASAN expected; spurious `-EDQUOT` from
  `FS_IOC_ADD_ENCRYPTION_KEY`, transient double quota charge visible in
  `/proc/keys`/keyctl quota, inflated `user_count` from
  `FS_IOC_GET_ENCRYPTION_KEY_STATUS` on the dying entry.
- **Fix sketch:** in `add_existing_master_key()`, test/revive first: if
  `!mk_present`, do the `refcount_inc_not_zero` before `add_master_key_user()`;
  on `add_master_key_user()` failure after a successful revive-inc, drop the
  active ref (`fscrypt_put_master_key_activeref` + restore present=false via
  the existing removal helper) as rollback. Also handle the
  user-already-present + `!mk_present` case by reviving instead of blind
  `return 0`.
- **Duplicate check:** no in-tree fix/TODO; lore/syzbot unverified (see header).
- **Benefit class:** correctness / self-DoS via quota, error-path refcount hygiene.
- **Mergeability: 3/5** — real ordering flaw, but race-only and low impact;
  needs maintainer care around the rollback locking.

### C2. `valid_key_spec()` never validates the reserved tail of `key_spec.u`; internal spec constructors leave it uninitialized

- **Where:** `fs/crypto/keyring.c:141-146` (`valid_key_spec`),
  `fs/crypto/policy.c:38-56` (`fscrypt_policy_to_key_spec`),
  `fs/crypto/keyring.c:877-885` (`fscrypt_verify_key_added`).
- **Bug:** `valid_key_spec()` checks `spec->__reserved` (the u32) and that
  type maps to a nonzero length, but not `u.__reserved[32]` beyond the
  descriptor (8 bytes) / identifier (16 bytes) actually used. Garbage in
  `u[8..31]` (descriptor) or `u[16..31]` (identifier) is accepted by
  ADD/REMOVE/GET_STATUS ioctls and, for ADD, copied verbatim into the
  persistent `mk->mk_spec` (`add_new_master_key`, `keyring.c:438`). Internal
  constructors compound it: `fscrypt_policy_to_key_spec()` and
  `fscrypt_verify_key_added()` build a stack `fscrypt_key_specifier` without
  zeroing it, leaving `__reserved` and the tail as stack garbage (ignored by
  `fscrypt_find_master_key`, which only compares type+len bytes — hence no
  functional break today, but KMSAN noise and an ABI reserved-bytes hole:
  every other reserved field in these ioctls *is* required zero).
- **Trigger sketch:** on an ext4/f2fs fscrypt mount,
  `FS_IOC_ADD_ENCRYPTION_KEY` with `key_spec.type=2 (IDENTIFIER)`,
  `u.identifier[16..31]=0xff…`, `raw_size=32`, valid raw key → succeeds
  (kernel overwrites identifier via HKDF but keeps the garbage tail in
  `mk_spec`). Same for `type=1` descriptor with `u[8..31]=0xff…` (root).
- **Signature:** ioctl returns 0 instead of `-EINVAL`; no crash. KMSAN would
  flag uninitialized-byte *reads* only if a future change compares/copies the
  full specifier.
- **Fix sketch:** extend `valid_key_spec()` with
  `memchr_inv(spec->u.__reserved + master_key_spec_len(spec), 0, 32 - len)`;
  `memset` the specifier in `fscrypt_policy_to_key_spec()` /
  `fscrypt_verify_key_added()` before filling fields.
- **Duplicate check:** no in-tree fix; lore/syzbot unverified (see header).
  Possible maintainer stance: tail-ignoring is deliberate forward-compat —
  hence the low score.
- **Benefit class:** ABI validation hardening / reserved-field hygiene.
- **Mergeability: 2/5.**

### C3. Symlink/fname sizing APIs: `max_len` underflow in `fscrypt_prepare_symlink()` and unchecked `+1`/`round_up` in fname sizing

- **Where:** `fs/crypto/hooks.c:283-287`, `fs/crypto/fname.c:166-180`
  (`__fscrypt_fname_encrypted_size`), `fs/crypto/fname.c:217-228`
  (`fscrypt_fname_alloc_buffer`).
- **Bug:** `fscrypt_prepare_symlink()` computes
  `max_len - sizeof(struct fscrypt_symlink_data) - 1` (i.e. `max_len - 3`) in
  unsigned arithmetic with no `max_len >= 3` guard; `max_len ∈ {0,1,2}` wraps
  to ~U32_MAX, `__fscrypt_fname_encrypted_size()` then returns a length
  exceeding the FS's stated maximum, and `disk_link->len += 3` hands the FS
  an over-long target to allocate/store. Related: `round_up(encrypted_len,
  padding)` in `__fscrypt_fname_encrypted_size()` can wrap u32 for
  `orig_len` near U32_MAX, and `kmalloc(max_presented_len + 1)` in
  `fscrypt_fname_alloc_buffer()` wraps for `max_encrypted_len == U32_MAX`.
  In-tree callers are safe today (ext4/f2fs pass `s_blocksize`, ceph
  `PATH_MAX`, ubifs `UBIFS_MAX_INO_DATA`; fname callers pass ≤NAME_MAX or a
  le16 symlink length, and `fscrypt_fname_encrypt()` also re-checks
  `olen >= iname->len`), so this is an exported-API robustness bug, not a
  currently reachable overflow.
- **Trigger sketch:** direct call (e.g. a KUnit/boot test or an out-of-tree
  FS) `fscrypt_prepare_symlink(encrypted_dir, "x", 1, /*max_len=*/2, &link)`
  → returns 0 with `link.len > 2` instead of `-ENAMETOOLONG`.
  `fscrypt_fname_alloc_buffer(U32_MAX, &s)` → kmalloc(0)-class undersize.
- **Signature:** over-long `disk_link->len` handed to FS symlink code
  (potential FS-side buffer overrun with a non-conforming caller); no in-tree
  reproducer.
- **Fix sketch:** `if (max_len < sizeof(struct fscrypt_symlink_data) + 1)
  return -ENAMETOOLONG;` before the subtraction; in
  `__fscrypt_fname_encrypted_size()` use `check_add_overflow`/`round_up`
  overflow-safe form or reject `orig_len > U32_MAX - 32`; in
  `fscrypt_fname_alloc_buffer()` reject `max_encrypted_len > U32_MAX - 1`
  (or use `kmalloc_add`/`array_size`).
- **Duplicate check:** no in-tree fix; lore/syzbot unverified (see header).
- **Benefit class:** API robustness / defence-in-depth against future FS callers.
- **Mergeability: 3/5** for the `prepare_symlink` guard (one-liner);
  **2/5** for the unreachable-in-tree arithmetic hardening.

### C4. `get_keyring_key()` reads provisioning-key payload without key semaphore or local length validation (UAF hypothesis rejected; hardening only)

- **Where:** `fs/crypto/keyring.c:682-717`, contrast legacy
  `find_and_lock_process_key` at `fs/crypto/keysetup_v1.c:60-66` which takes
  `down_read(&key->sem)`.
- **Investigation:** the obvious hypothesis — race with `keyctl_revoke`/
  update freeing/replacing the payload, or a negative key giving
  `payload == NULL` — does **not** hold today: the provisioning type has no
  `.update`/`.revoke` ops (payload immutable after instantiate), revoke only
  sets flags/expiry, `lookup_user_key()` waits for construction and rejects
  `KEY_IS_UNINSTANTIATED`, and the held key ref prevents destruction.
  `fscrypt_provisioning_key_preparse()` (`keyring.c:609-633`) bounds
  `datalen - sizeof(payload)` to 16..64 (raw) / 16..128 (HW-wrapped,
  `BLK_CRYPTO_MAX_HW_WRAPPED_KEY_SIZE`), and `secret.bytes` is
  `FSCRYPT_MAX_ANY_KEY_SIZE` = 128, so the unchecked
  `memcpy(secret->bytes, payload->raw, key->datalen - sizeof(*payload))`
  cannot overflow *given that invariant*. Residual issue is purely that the
  safety rests entirely on the type's immutability + preparse invariant,
  with no `down_read`/RCU, no `key_validate()`, and no local
  `datalen >= sizeof(payload)` / size-vs-buffer assert — unlike every other
  keyring-payload reader pattern in-tree.
- **Trigger sketch:** create `fscrypt-provisioning` key via
  `add_key("fscrypt-provisioning", …)` (identifier, flags=1, 128-byte raw),
  then hammer `FS_IOC_ADD_ENCRYPTION_KEY` with `key_id` from one thread and
  `keyctl_revoke`/`KEYCTL_UPDATE` from another. Expected on current code:
  no crash (update returns `-EOPNOTSUPP`, revoke doesn't free payload).
- **Signature:** none today; would become KASAN UAF in the `memcpy` at
  `keyring.c:708` if a future change adds `.update`/`.revoke` to the type.
- **Fix sketch:** `down_read(&key->sem)` + `key_validate(key)` + explicit
  `key->datalen < sizeof(*payload)` and
  `secret->size > sizeof(secret->bytes)` checks before the copy, mirroring
  `find_and_lock_process_key()`.
- **Duplicate check:** no in-tree fix; lore/syzbot unverified (see header).
- **Benefit class:** defence-in-depth / invariant locality.
- **Mergeability: 2/5** — maintainer may deem it unnecessary churn given the
  immutability argument.

### C5. Add/remove-key ioctls perform the operation before the final `copy_to_user`/`put_user`, so `-EFAULT` can mean "done but reported failed"

- **Where:** `fs/crypto/keyring.c:795-808` (`fscrypt_ioctl_add_key`: key is
  installed by `add_master_key()` at line 795, identifier copied out at
  801-804, failure → `-EFAULT`), `fs/crypto/keyring.c:1137-1141`
  (`do_remove_key`: removal/eviction attempted, then
  `put_user(status_flags, …)` failure overwrites `err`).
- **Trigger sketch:** `mmap` the ioctl arg in a `PROT_READ` page (initial
  `copy_from_user` succeeds, `copy_to_user` of the identifier / `put_user`
  of `removal_status_flags` faults). `FS_IOC_ADD_ENCRYPTION_KEY` returns
  `-EFAULT`, yet `FS_IOC_GET_ENCRYPTION_KEY_STATUS` shows the key PRESENT
  and the user quota is charged; symmetrically, REMOVE returns `-EFAULT`
  after actually removing. Deterministic, single-threaded.
- **Signature:** errno semantics lie; no memory unsafety (caller's own key).
- **Fix sketch:** compute the identifier before `do_add_master_key()`
  (it is already computed in `add_master_key()` pre-insert), copy it out
  first, then add; for remove, pre-check writability or ignore a
  `put_user` failure after a successful removal (return 0). At minimum,
  document the semantics.
- **Duplicate check:** no in-tree fix; lore/syzbot unverified (see header).
- **Benefit class:** correctness of errno/error-path semantics.
- **Mergeability: 2/5** — likely "won't fix / documented behaviour" territory.

## Checked and found safe (whole-function review)

- **Key add bounds:** `valid_key_spec` type gate via `master_key_spec_len`
  (`keyring.c:141-146,642-651`); descriptor requires `CAP_SYS_ADMIN`
  (`keyring.c:765-767`); HW-wrapped flag requires identifier type
  (`keyring.c:771-777`); raw size 16..64 / HW 16..128 via
  `fscrypt_valid_key_size` (`keyring.c:600-607,787-793`); `key_id` path
  requires `raw_size==0` and exact type+flags match, preventing v1↔v2 and
  raw↔HW confusion (`keyring.c:779-785,704-705`); raw vs HW identifier KDF
  contexts are separated (`keyring.c:561-591`), so identifier collisions
  between the two key classes need a 128-bit HKDF collision. Re-adding an
  existing descriptor with a different key is a silent no-op
  (`add_existing_master_key`, present key) — root-only, by-design identity.
- **Provisioning preparse:** `datalen < sizeof(payload)` rejected before
  subtraction, size bounds, type whitelist, flags whitelist, `kmemdup`
  (`keyring.c:609-633`). Legacy subscribed-key payload: exact
  `datalen == sizeof(struct fscrypt_key)` checked *before* dereferencing
  `payload->size`, min-size enforced, key sem held (`keysetup_v1.c:60-90`).
- **Policy parsing (ioctl):** version-first read + per-version size gate,
  only `size-1` bytes copied (`policy.c:530-539`); v1 checks modes/flags/
  direct-key/casefold (`policy.c:200-232`); v2 additionally checks mutually
  exclusive flags, `log2_data_unit_size ∈ [9, i_blkbits]`, IV_INO_LBLK
  prerequisites, and `__reserved[3]==0` (`policy.c:234-307`). Mode array
  indexing in `supported_direct_key_modes` is reached only after the
  valid-modes check. `fscrypt_policies_equal` compares only after version
  equality (`policy.c:29-36`).
- **On-disk context (crafted image):** `fscrypt_context_is_valid` requires
  `ctx_size == exact per-version size (28 / 40)` (`fscrypt_private.h:109-127`),
  so version/size confusion (v2 header with 28-byte xattr, 100-byte xattr,
  zero-length) is rejected in `fscrypt_policy_from_context`
  (`policy.c:403-449`) before any field use beyond byte 0. FS callbacks:
  ext4/f2fs/ubifs delegate to xattr-get with the 40-byte stack buffer
  (`-ERANGE` on oversize); ceph checks `ctxlen` against both auth length
  and buffer length before `memcpy` (`fs/ceph/crypto.c:32-40`).
  `fscrypt_get_encryption_info` then re-checks `fscrypt_supported_policy`
  before key setup (`keysetup.c:703-721`); failures degrade to
  ENOKEY/EINVAL or, with `allow_unsupported`, to no-key handling that still
  permits deletion but not open/link/rename (`keysetup.c:686-728`,
  `hooks.c:83-126`, `policy.c:663-718` — the both-unrecognized-policies
  allowance in `fscrypt_has_permitted_context` is deletion-only because
  `fscrypt_file_open` fails earlier at `fscrypt_require_key`).
- **Filename length arithmetic:** for all in-tree callers
  `__fscrypt_fname_encrypted_size` receives `orig_len ≤ max_len ≤ NAME_MAX`
  (filenames) or symlink bounds ≪ U32_MAX, so `round_up` cannot wrap; the
  `min(encrypted_len, max_len)` truncation still yields ≥ `orig_len`
  (both operands ≥ `orig_len`), and `fscrypt_fname_encrypt` additionally
  `WARN_ON_ONCE(olen < iname->len)`-guards before `memcpy` (`fname.c:108-111`).
  Decrypt path rejects disk names < 16 bytes with `-EUCLEAN` before
  touching the cipher (`fname.c:283-284`); no-key decode bounds:
  `ret` must be ≥ offsetof(bytes[1]) (dirhash fully present) and either
  ≤149-byte payload or exactly `FSCRYPT_NOKEY_NAME_MAX`, with the
  `disk_name==NULL` hash-match case handled in `fscrypt_match_name`
  (`fname.c:386-453`). Symlink read path bounds-checks the le16 length
  against `max_size` before use (`hooks.c:396-418`); the le16 truncation in
  the encrypt path is unreachable via VFS (`PATH_MAX` ≤ 4096).
- **Refcount paths otherwise:** setup win/lose race in
  `fscrypt_setup_encryption_info` correctly drops the structural ref and
  destroys only owned keys on the lose path (`keysetup.c:637-666`);
  `put_crypt_info` pairing (`keysetup.c:556-584`); v1 direct-key table
  insert/free locking and descriptor+sb+mode+key comparison
  (`keysetup_v1.c:127-205`); `fscrypt_prepare_setflags` NULL-`mk` hypothesis
  rejected — a v2 `ci` only exists with a non-NULL `ci_master_key` by
  construction (`hooks.c:214-220` vs `keysetup.c:480-510,629`), though a
  cheap NULL guard would be harmless.
- **`FS_IOC_GET_ENCRYPTION_POLICY_EX`:** size gate is against the
  kernel-computed `policy_size` from an already-validated policy, and the
  8-byte `copy_from_user` of `policy_size` touches only that field
  (`policy.c:594-622`). No overflow.
