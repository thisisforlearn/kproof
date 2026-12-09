# Fresh IMA/EVM security-integrity hunt — 2026-12-09

Scope read in full: `security/integrity/ima/*`, `evm/evm_main.c`,
`platform_certs/platform_keyring.c`, `iint.c`, `integrity*.h`, `digsig.c`,
plus the `security_file_post_open` plumbing declaration in
`security/security.c:2773-2787`. Kernel tree was not modified. Line numbers
below are from the tree as read.

CI note (applies to most candidates): no TPM is required to exercise IMA
measurement/appraisal paths. `ima_init()` explicitly continues in
TPM-bypass mode (`security/integrity/ima/ima_init.c:129-131`), and
`ima_pcr_extend()` returns 0 without a chip
(`security/integrity/ima/ima_queue.c:220-225`). A minimal QEMU guest with
`CONFIG_IMA=y`, `CONFIG_IMA_APPRAISE=y` (for the appraise candidates) and
root in an initramfs is enough for the top trigger. Policies are the main
cost: they must be supplied either as built-in cmdline policy
(`ima_policy=tcb,appraise_tcb`) or written once to
`/sys/kernel/security/ima/policy` as root.

## Ranked summary

| # | Candidate | Type | Confidence | Severity if real | CI feasibility |
|---|-----------|------|-----------|------------------|----------------|
| 1 | Recursive `dentry_open()` re-enters `process_measurement()` and self-deadlocks on `iint->mutex` for write-only files | hang/deadlock | 85% | task hang, system-wide stall of that inode | High: no TPM, one policy + one `open(O_WRONLY)` |
| 2 | Lock-order inversion `iint->mutex -> inode_lock` (appraise/update) vs `inode_lock -> iint->mutex` (truncate reset), if truncate hooks run under `inode_lock` | AB-BA deadlock | 30% (caller lock context unverified in allowed scope) | deadlock of two tasks | Medium: needs concurrent appraise + truncate; needs lock-context confirmation first |
| 3 | NULL deref in `process_measurement()` error tail when `ima_inode_get()` fails under non-enforcing appraisal + `FMODE_WRITE` | NULL deref / oops | 75% (code path certain, ENOMEM trigger rare) | kernel oops | Low: needs fault injection / memory pressure |
| 4 | `ima_queue_staged_delete_all()` orphans and leaks all staged entries when the replacement hash-table allocation fails | leak | 85% (code path certain, ENOMEM trigger rare) | one-shot leak of the staged list | Low: `CONFIG_IMA_STAGING` + `ima_flush_htable` + fault injection |
| 5 | `ima_restore_measurement_list()` leaks the template entry on hash-calculation / restore failure | leak | 80% | one-shot boot-time leak | Low: kexec restore + failure injection |
| 6 | Unsynchronised `ima_process_keys`/`timer_expired` and lockless `keyring[]` lazy init | data races (KCSAN), possible key-ref leak | 90% race exists; ~30% serious impact | KCSAN reports; benign-mostly | Medium: KCSAN + concurrent key ops |

---

## 1. Self-deadlock: `ima_calc_file_hash()` re-open re-enters IMA under `iint->mutex`

**Confidence: 85%.** This matches the reported shape ("task hung in
`process_measurement`") and is reachable with a stock appraise policy.

### Evidence

- `process_measurement()` locks the per-inode mutex and only unlocks at the
  very end, across collection, storing, appraisal and audit:

  ```c
  // security/integrity/ima/ima_main.c:319,471-475
  mutex_lock(&iint->mutex);
  ...
  out_locked:
      ...
      mutex_unlock(&iint->mutex);
  ```

- Collection is called under that lock (the API comment even codifies it):

  ```c
  // security/integrity/ima/ima_api.c:239-245
   * Must be called with iint->mutex held.
  int ima_collect_measurement(...)
  ...
  // security/integrity/ima/ima_api.c:300
          result = ima_calc_file_hash(file, hash_hdr);
  ```

- `ima_calc_file_hash()` for a file that is not readable opens a *new*
  read-only file instance for the same path:

  ```c
  // security/integrity/ima/ima_crypto.c:264-274
      /* Open a new file instance in O_RDONLY if we cannot read */
      if (!(file->f_mode & FMODE_READ)) {
          ...
          f = dentry_open(&file->f_path, flags, file->f_cred);
          ...
          new_file_instance = true;
      }
  ```

- A normal open of that path invokes the `file_post_open` LSM hook, for
  which IMA registers `ima_file_check` -> `process_measurement`:

  ```c
  // security/integrity/ima/ima_main.c:1358
      LSM_HOOK_INIT(file_post_open, ima_file_check),
  // security/integrity/ima/ima_main.c:686-688
      return process_measurement(file, current_cred(), &prop, NULL, 0,
                     mask & (MAY_READ | MAY_WRITE | MAY_EXEC |
                         MAY_APPEND), FILE_CHECK, 0, false);
  // security/security.c:2783-2785
  int security_file_post_open(struct file *file, int mask)
  {
      return call_int_hook(file_post_open, file, mask);
  }
  ```

- No recursion guard exists in the tree as read: searching
  `security/integrity` for recursion/nesting guards around IMA measurement
  found none, and `ima_iint.c:35-56` only annotates lockdep classes for
  overlayfs stack depth — the mutex object is still the same per-inode
  mutex.

### Trace

1. Root opens a regular, root-owned file `O_WRONLY` (no `FMODE_READ`).
2. `ima_file_check` -> `process_measurement`. With the built-in
   `appraise_tcb` policy, the rule `appraise fowner=0` has **no func and
   no mask** (`ima_policy.c:223-230`), so a `FILE_CHECK`/`MAY_WRITE` open
   matches and `action` includes `IMA_APPRAISE|IMA_FILE_APPRAISE`.
   `ima_inode_get()` allocates/finds the iint (ima_main.c:302-306), the
   temporary `inode_lock` is dropped (ima_main.c:312), and
   `mutex_lock(&iint->mutex)` is taken (ima_main.c:319).
3. `ima_collect_measurement()` -> `ima_calc_file_hash()` sees no
   `FMODE_READ` and calls `dentry_open(..., O_RDONLY, ...)`.
4. That open fires `file_post_open` -> nested `process_measurement()` for
   the **same inode/iint**. The nested call matches the same maskless
   appraise rule (now with `MAY_READ`), so `action != 0`, it re-finds the
   same iint, and blocks forever at `mutex_lock(&iint->mutex)`
   (ima_main.c:319) — a classic self-deadlock. The outer `inode_lock` was
   already released, so nothing else unblocks it.
5. The same contract flaw is reachable from a second caller:
   `ima_check_last_writer()` holds `iint->mutex` (ima_main.c:215) and calls
   `ima_update_xattr()` -> `ima_collect_measurement()` (ima_appraise.c:617),
   so closing the last writer of an `O_WRONLY` appraised file in fix/hash
   mode hits the same re-open under the same lock.

### Disproof attempts

- *"Nested open returns early because action==0."* Only for policies whose
  rules are `MAY_WRITE`-only (e.g. a lone `measure func=FILE_CHECK
  mask=MAY_WRITE`): the nested `MAY_READ` open then fails the mask check
  and `process_measurement` returns at ima_main.c:291-292. The stock
  `appraise_tcb` rule and common `mask=^MAY_WRITE` / maskless rules do
  match nested reads, so the deadlock stands for realistic policies.
- *"The nested call sees IMA_DONE and skips the lock."* No — the mutex is
  taken at line 319 before any done-flag filtering (lines 367-393).
- *"A different iint is used."* No — both opens resolve to the same inode
  security blob (`ima_inode_get_iint`, ima.h:244-254).

### Trigger (QEMU, minimal)

- Config: `CONFIG_IMA=y`, `CONFIG_IMA_APPRAISE=y`; cmdline
  `ima_policy=tcb,appraise_tcb` (built-in policies added in
  `ima_policy.c:974-1034`). No TPM needed (ima_init.c:129-131).
- In the guest as root: create a regular file (initramfs rootfs is fine —
  the appraise rule matches regardless of the tmpfs dont-measure rule,
  which only clears the measure action), then
  `open(path, O_WRONLY)`. Expected: open never returns; SysRq `w` shows
  the task in `process_measurement` -> `ima_collect_measurement` ->
  `ima_calc_file_hash` -> `dentry_open` -> `ima_file_check` ->
  `process_measurement` -> `mutex_lock`.
- Custom-policy variant: write `appraise func=FILE_CHECK mask=^MAY_WRITE`
  style rules to the securityfs policy file as root, same reproducer.

### Fix sketch (NOT applied)

Do not re-open under `iint->mutex`. Options, roughly in order of
precedence:

1. Hash without the LSM-visible open: add an internal open variant that
   skips `security_file_post_open` for IMA's own read instance, or make
   `ima_calc_file_hash()` fail cleanly (`-EBADF`, already tolerated by
   callers at ima_main.c:426) for non-readable files instead of
   re-opening. Loses appraisal of write-only opens — behaviour change to
   discuss upstream.
2. Collect-then-lock, mirroring the existing precedent in
   `__ima_inode_hash()` (ima_main.c:740-758): hash into a temporary iint
   with no lock held, then lock and adopt the hash only if
   `IMA_COLLECTED` is not yet set.
3. Drop `iint->mutex` around the `dentry_open`+hash and re-check
   `IMA_COLLECTED`/flags after reacquiring (careful with the
   flag-clearing logic at ima_main.c:321-390).

### Existing patches / mitigations in tree

None for this path. Related but distinct mitigations exist: the crypto
module-request recursion guard (`ima_kernel_module_request`,
ima_main.c:1307-1313) and the overlayfs lockdep annotation
(ima_iint.c:35-56). No per-task recursion flag, no trylock, no open
bypass was found in the tree as read.

---

## 2. Possible AB-BA: `iint->mutex -> inode_lock` vs truncate reset under `inode_lock`

**Confidence: 30%** — hinges on the lock context of the truncate LSM
hooks, which is outside the files I was permitted to read. Included
because it is the only other plausible cross-lock inversion in this
subsystem and is cheap to confirm/refute.

### Evidence

Order A (`iint -> inode`) is explicit in two places:

```c
// security/integrity/ima/ima_main.c:319,445-450  (iint->mutex held, then:)
            inode_lock(inode);
            rc = ima_appraise_measurement(...);
            inode_unlock(inode);
// security/integrity/ima/ima_appraise.c:604-623 (called with iint->mutex held
// from ima_check_last_writer, ima_main.c:215,227)
    inode_lock(file_inode(file));
    ima_fix_xattr(dentry, iint);
    inode_unlock(file_inode(file));
```

Order B (`inode -> iint`) would come from the truncate hooks:

```c
// security/integrity/ima/ima_main.c:698-726
static void ima_reset_action_flags(struct inode *inode)
{
    ...
    mutex_lock(&iint->mutex);          // line 709
    iint->flags &= ~IMA_DONE_MASK;
    ...
}
static int ima_path_truncate(const struct path *path)  { ima_reset_action_flags(...); ... }
static int ima_file_truncate(struct file *file)        { ima_reset_action_flags(...); ... }
```

registered as `path_truncate`/`file_truncate` hooks (ima_main.c:1363,1369).

### Disproof attempt (why confidence is low)

Other IMA hooks that *do* run under `inode_lock` conspicuously avoid
taking `iint->mutex` and use only atomic bits instead:
`ima_inode_post_setattr` (ima_appraise.c:650-653, whose comment at
632-635 confirms the caller holds `i_mutex`) and
`ima_reset_appraise_flags` (ima_appraise.c:682-698). That design strongly
suggests the truncate hooks are deliberately invoked *before*
`inode_lock` is taken, in which case no cycle exists: the truncate thread
waits on `iint->mutex` while holding nothing, and the appraisal thread
acquires `inode_lock` freely and finishes. I could not verify the
`notify_change`/`do_truncate` lock context within the permitted read
scope, so this remains unresolved rather than asserted.

### Trigger / consequence if real

Two threads on the same appraised inode: one in `process_measurement`
holding `iint->mutex` and waiting for `inode_lock` in appraisal, one in
truncate holding `inode_lock` and waiting for `iint->mutex` in
`ima_reset_action_flags` → deadlock. Needs `CONFIG_IMA_APPRAISE` and a
matching appraise rule.

### Fix sketch (NOT applied)

If the hooks ever run under `inode_lock`: replace the locked reset with
an atomic "invalidate on next process_measurement" flag (pattern already
used by `IMA_CHANGE_XATTR`), clearing `IMA_DONE_MASK` in
`process_measurement` under `iint->mutex`. Otherwise, document the
lock-context requirement next to `ima_reset_action_flags()`.

---

## 3. NULL deref: `process_measurement()` tail on `ima_inode_get()` failure

**Confidence: 75%** that the dereference is reachable as written;
triggering the ENOMEM is the hard part.

### Evidence

```c
// security/integrity/ima/ima_main.c:294,302-315
    must_appraise = action & IMA_APPRAISE;
    ...
    if (action) {
        iint = ima_inode_get(inode);
        if (!iint)
            rc = -ENOMEM;
    }
    ...
    if (rc)
        goto out;                       // iint == NULL here
// security/integrity/ima/ima_main.c:481-486
    if (must_appraise) {
        if (rc && (ima_appraise & IMA_APPRAISE_ENFORCE))
            return -EACCES;
        if (file->f_mode & FMODE_WRITE)
            set_bit(IMA_UPDATE_XATTR, &iint->atomic_flags);  // NULL iint
    }
```

`ima_inode_get()` returns NULL only on allocation failure
(`ima_iint.c:99-101`, `kmem_cache_alloc(..., GFP_NOFS)`).

### Trace / disproof

- In enforcing mode the function returns `-EACCES` before the dereference
  — safe. In `log`/`fix`/non-enforce modes (`IMA_APPRAISE_LOG=0x04`,
  `IMA_APPRAISE_FIX=0x02`, ima.h:476-478; settable via
  `ima_appraise=log|fix`, ima_appraise.c:38-43) execution falls through
  to `set_bit(..., &iint->atomic_flags)` with `iint == NULL` whenever the
  original open was for writing.
- `must_appraise` requires an appraise action, which requires
  `CONFIG_IMA_APPRAISE` policy match; with appraisal compiled out,
  `ima_update_policy_flags()` clears `IMA_APPRAISE`
  (ima_policy.c:870-872) and this tail is unreachable.
- The neighbouring `ima_rdwr_violation_check()` NULL-iint use (ima_main.c:
  159-167) was checked and is *not* a bug: it is only reached with
  `iint == NULL` when `action == 0`, hence `must_measure == 0`, and both
  dereferences are guarded by that.

### Trigger

`ima_appraise=log` (or fix), appraise-matching policy, open a matching
regular file `O_WRONLY` while the iint slab allocation is made to fail
(fault injection / memory pressure in a test guest; crashes as a NULL
oops in `process_measurement`).

### Fix sketch (NOT applied)

Guard the tail: `if ((file->f_mode & FMODE_WRITE) && iint)`, or bail out
before setting the bit when `rc == -ENOMEM`.

---

## 4. Leak: `ima_queue_staged_delete_all()` orphans staged entries on htable ENOMEM

**Confidence: 85%** (code path certain; trigger needs fault injection).

### Evidence

```c
// security/integrity/ima/ima_queue.c:380-394
    list_replace(&ima_measurements_staged, &ima_measurements_trim);
    INIT_LIST_HEAD(&ima_measurements_staged);
    atomic_long_set(&ima_num_records[BINARY_STAGED], 0);
    ...
    if (ima_flush_htable) {
        old_queue = ima_alloc_replace_htable();
        if (IS_ERR(old_queue)) {
            mutex_unlock(&ima_extend_list_mutex);
            return PTR_ERR(old_queue);       // trim list (stack) discarded
        }
    }
```

On allocation failure the function returns with the staged entries
detached into the *stack* list `ima_measurements_trim`, counts already
zeroed, and no `ima_queue_delete()` call — every queued entry, template
entry, digest array and template datum is permanently leaked and
unreachable. `ima_alloc_replace_htable()` fails only on
`kzalloc_objs(..., IMA_MEASURE_HTABLE_SIZE)` ENOMEM (ima_queue.c:73-86).

### Trigger

`CONFIG_IMA_STAGING=y`, boot parameter `ima_flush_htable`
(ima_queue.c:27-37), non-empty staged list, root writes `D\n` to the
staged measurements securityfs file while the htable allocation fails
(fault injection). Also requires `CAP_SYS_ADMIN` write access
(ima_fs.c:306-307).

### Fix sketch (NOT applied)

Allocate the replacement htable *before* `list_replace()`, or on error
splice `ima_measurements_trim` back onto `ima_measurements_staged` and
restore the counts/size before returning.

---

## 5. Leak: `ima_restore_measurement_list()` drops entries on error

**Confidence: 80%.**

### Evidence

```c
// security/integrity/ima/ima_template.c:523-545
        if (memcmp(hdr[HDR_DIGEST].data, zero, sizeof(zero))) {
            ret = ima_calc_field_array_hash(&entry->template_data[0], entry);
            if (ret < 0) {
                ...
                ret = -EINVAL;
                break;                       // entry leaked
            }
        }
        ...
        ret = ima_restore_measurement_entry(entry);
        if (ret < 0)
            break;                           // entry leaked
```

Both failure exits `break` out of the loop without
`ima_free_template_entry(entry)`. `ima_restore_measurement_entry()` only
fails when the queue-entry allocation fails before linking
(ima_queue.c:509-517 -> 174-178), so the entry is not on any list at the
`break` and is simply lost (entry + digests + template data).

### Trigger

Kexec into a kernel with a non-empty carried-over measurement list
(`CONFIG_IMA_KEXEC`) where a hash computation or the queue-entry
allocation fails during restore (fault injection / corrupted buffer).
One-shot boot-time leak; the loop stops, so at most one entry per boot.

### Fix sketch (NOT applied)

`ima_free_template_entry(entry)` before each `break` (verifying the
entry was not linked in the `ima_restore_measurement_entry` failure
case — it is not, per ima_queue.c:174-178).

---

## 6. Unsynchronised key-measurement gating (`ima_queue_keys`, `digsig` keyring)

**Confidence: 90% that unsynchronised accesses exist; impact mostly
KCSAN noise, hence last.**

### Evidence

```c
// security/integrity/ima/ima_queue_keys.c:20,33-46
static bool ima_process_keys;
static bool timer_expired;
static void ima_keys_handler(struct work_struct *work)
{
    timer_expired = true;                        // unlocked write
    ima_process_queued_keys();
}
// security/integrity/ima/ima_queue_keys.c:138-149,174-177
    if (ima_process_keys)                        // unlocked read
        return;
    mutex_lock(&ima_keys_lock);
    if (!ima_process_keys) { ima_process_keys = true; ... }
...
inline bool ima_should_queue_key(void) { return !ima_process_keys; }  // unlocked
```

and the queued-key list is walked without `ima_keys_lock` after the flag
flip (ima_queue_keys.c:160-171). Similarly the lazy keyring creation is
unlocked:

```c
// security/integrity/digsig.c:42-59
    if (!keyring[id]) {
        keyring[id] = request_key(&key_type_keyring, keyring_name[id], NULL);
        ...
    }
    return keyring[id];
```

called concurrently from appraisal paths on different inodes.

### Disproof / impact assessment

- `ima_queue_key()` re-checks the flag under `ima_keys_lock`
  (ima_queue_keys.c:114-118), so no entry can be added to `ima_keys`
  after processing starts — the lockless walk does not race with adds.
- Only the first caller flips `ima_process_keys` (under lock), so the
  list is processed exactly once despite the unlocked outer check.
- Timer/expiry races only toggle measure-vs-drop for queued keys, which
  the code already tolerates (ima_queue_keys.c:161).
- The `digsig.c` race can at worst overwrite `keyring[id]` and leak one
  key reference if two threads create the ring simultaneously; in
  practice the rings are created at init (`__integrity_init_keyring`,
  digsig.c:100-125) before concurrent appraisal.

Net: legitimate KCSAN findings and a theoretical one-ref leak, not a
demonstrated functional bug. Worth a cleanup (`READ_ONCE`/`WRITE_ONCE`
or move both bools under `ima_keys_lock`; guard `integrity_keyring_from_id`
with a mutex), not worth a standalone syzbot chase.

### Fix sketch (NOT applied)

Protect `ima_process_keys`/`timer_expired` consistently (or make them
`bool` accessed only under `ima_keys_lock`); add a small mutex (or
`request_key` under lock) in `integrity_keyring_from_id()`.

---

## Checked and cleared (disproofs)

- **`ima_queue_delete_partial()` lockless walk + `__list_cut_position`**
  (ima_queue.c:435-457): the pre-lock RCU walk is safe as written —
  `ima_fs.c` enforces single-writer exclusion for all measurement-list
  files via `ima_measure_mutex` (`ima_measure_lock`, ima_fs.c:244-279;
  write opens require `CAP_SYS_ADMIN`, ima_fs.c:306-307), so neither
  staging nor a second deleter can move/delete entries between the walk
  and the cut. Appends during the walk are bounded by the counted `qe`.
  `qe` is only dereferenced after the `req_value_copy > 0` early return,
  so the empty-list case is safe.
- **`ima_queue_delete()` freeing `template_data` without
  `synchronize_rcu()`** (ima_queue.c:484-496): safe under the same
  single-writer exclusion — seq-file readers cannot be open concurrently
  with a writer (ima_fs.c:264-268), and the only RCU hash-table reader
  (`ima_lookup_digest_entry`, ima_queue.c:106-127) touches digests only,
  which are freed only when the table is disabled/flushed under lock
  with `synchronize_rcu()` (ima_queue.c:388-403).
- **`ima_audit_measurement()` using `iint->ima_hash`** (ima_api.c:404):
  collection allocates `ima_hash` (zeroed digest) before returning the
  `-EINVAL/-EBADF` codes that still reach the audit call
  (ima_api.c:303-314), and the `-ENOMEM` case jumps over the audit
  entirely (ima_main.c:426-427). No reachable NULL found.
- **EVM `evm_inode_copy_up_xattr()`** (evm/evm_main.c:1030-1060): the
  second early return without `kfree` is unreachable — the first
  `rc <= 0` return already covers `rc < 1`. No leak constructed.
- **`ima_collect_modsig()` size subtraction** (ima_modsig.c:108-110):
  `ima_read_modsig()` only succeeds when the buffer provably contains
  marker + signature header + `sig_len` bytes (ima_modsig.c:50-65), and
  collect is only called with the same buffer/size, so no underflow.
- **`ima_process_queued_keys()`/`cancel_delayed_work_sync`**: the lock
  is released before cancelling (ima_queue_keys.c:152-158), so the
  worker-thread self-call path cannot deadlock on `ima_keys_lock`.

## Existing patches

No patches for candidates 1–5 were found in the tree as read (the clone
is depth-1, so no history to confirm absence upstream). Existing related
mitigations noted inline: crypto module-request recursion guard
(ima_main.c:1307-1313), overlayfs lockdep classes (ima_iint.c:43-56),
unlocked temporary-iint collection precedent (ima_main.c:740-758), and
the `ima_measure_mutex` single-writer scheme (ima_fs.c:35-41,244-298).
