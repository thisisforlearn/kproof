# KVM x86 bug hunt — findings7/kvm-hunt.md

- Date: 2026-12-15
- Kernel tree (read-only, not modified): `D:\bugs-in-linux\linux`,
  git HEAD `36727e33dc6a7655d52370afb22696a0b418d70c` (2026-12-07,
  "myri10ge: fix arm64 build error"); `Makefile` reports 7.4.0-rc6.
  The checkout is shallow (`--is-shallow-repository=true`, 1 commit), so no
  committed-history duplicate search was possible locally.
- Scope honoured: `arch/x86/kvm/` only (`x86.c`, `cpuid.c`, `msrs.c`,
  `pmu.c`, `regs.c`, `lapic.c`, `ioapic.c`, `i8254.c`, `irq.c`, `xen.c`,
  `hyperv.c`, `mmu/`, `vmx/`, `svm/`). Two out-of-scope files were read
  once each, read-only, only to confirm a helper's semantics and are noted
  where used: `virt/kvm/kvm_main.c:2085` (memslot `guest_phys_addr +
  memory_size` overflow is already rejected in common code, which is what
  makes the unchecked addition at `x86.c:10294` safe — checked, not a
  finding) and `drivers/crypto/ccp/sev-dev.c:2076-2086` /
  `include/linux/psp-sev.h:50` (`psp_copy_user_blob()` caps at
  `SEV_FW_BLOB_MAX_SIZE`, used as the contrast in finding 3).
- Method: targeted audit of every userspace-reachable setter in scope
  (memslot prepare/alloc, CPUID/MSR/PMU-filter ioctls, vCPU-events,
  lapic/pic/ioapic/pit state restore, Xen/Hyper-V attrs, SEV/TDX command
  handlers, VMX/SVM `KVM_SET_NESTED_STATE`), then a second targeted re-read
  of every finalist on 2026-12-15; every line number below was re-confirmed
  against the files as read. No kernel files modified, nothing built or
  run (per task constraints), so every "proof" is a designed-but-not-
  executed repro.
- Duplicate gate (HARD GATE): per finalist, searches were attempted on
  2026-12-15 — web search (HTTP 402 on all queries), lore.kernel.org and
  patchwork.kernel.org (both return an Anubis proof-of-work bot wall to
  this environment), DuckDuckGo HTML (bot challenge), and the syzbot
  dashboard URL (404). Duplicate status is therefore **UNVERIFIED for
  every finding**: no duplicate is claimed absent, and each item must be
  re-checked against lore/PatchWork/syzbot by a human before submission.

## Summary

| # | Finding | Location | Score /5 |
|---|---------|----------|----------|
| 1 | SVM `KVM_SET_NESTED_STATE`: `nested_svm_load_cr3()` failure after guest mode is entered returns `-EINVAL` but leaves the vCPU in guest mode on `vmcb02` with the L1 save already overwritten and the MMU never switched — failed restore silently installs half-restored L2 state (VMX unwinds correctly; SVM does not) | `arch/x86/kvm/svm/nested.c:2079-2118` (enter at `:866`, fail at `:720-721`) | 3 |
| 2 | `KVM_SET_VCPU_EVENTS` returns `-EINVAL` from the middle of `kvm_vcpu_ioctl_x86_set_vcpu_events()` — after exception/interrupt/NMI/SIPI state (and, with SMM on, `kvm_smm_changed()`) has already been applied — so a rejected restore leaves the new state installed | `arch/x86/kvm/x86.c:3042-3148` (late returns `:3128-3130`, `:3142-3143`) | 3 |
| 3 | SEV `sev_send_update_data()` allocates userspace-sized `hdr_len`/`trans_len` kernel buffers with plain `kzalloc(GFP_KERNEL)` and no `SEV_FW_BLOB_MAX_SIZE` cap — the one SEV blob path that skips the cap every sibling command (and `psp_copy_user_blob()`) applies | `arch/x86/kvm/svm/sev.c:1734-1757` | 2 |

Scores weigh reachability, impact, mergeability of the fix, and proof
feasibility. On proof feasibility in this project's nested-QEMU setup:
finding 2 needs only a direct `/dev/kvm` on any KVM host (even an L1 guest
of QEMU works) — trivial. Finding 1 needs nested SVM: an AMD host with
nested SVM exposed to the L1 guest (`-cpu host`, host `kvm_amd.nested=1`),
then a reproducer *inside* L1 opening L1's `/dev/kvm` and creating the L2
VM — feasible on AMD, impossible on an Intel-only CI host (the VMX
analogue noted under finding 1 covers Intel). Finding 3 needs a real AMD
PSP with SEV enabled (`sev_guest()` gate); SEV cannot be nested into a
QEMU guest-of-guest, so it is host-only and effectively unprovable in the
nested harness.

---

## 1. SVM `KVM_SET_NESTED_STATE` failure leaves the vCPU in guest mode — 3/5

**Location:** `arch/x86/kvm/svm/nested.c:2079-2118`; failure source
`nested_svm_load_cr3()` at `:717-721`; guest-mode entry at `:866` inside
`nested_vmcb02_prepare_control()` (`:853`).

(Re-read confirmed.)

```c
2079	if (is_guest_mode(vcpu))
2080		svm_leave_nested(vcpu);
2081	else
2082		svm->nested.vmcb02.ptr->save = svm->vmcb01.ptr->save;
...
2093	svm_copy_vmrun_state(vcpu, &svm->vmcb01.ptr->save, save);
2094	nested_copy_vmcb_control_to_cache(svm, ctl);
2095
2096	svm_switch_vmcb(svm, &svm->nested.vmcb02);
2097
2098	if (use_separate_l2_pat)
2099		vmcb_set_gpat(svm->vmcb, kvm_state->hdr.svm.gpat);
2100
2101	nested_vmcb02_prepare_control(svm);	/* enter_guest_mode() at :866 */
...
2109	vmcb_mark_all_dirty(svm->vmcb);
...
2115	ret = nested_svm_load_cr3(&svm->vcpu, vcpu->arch.cr3,
2116				  nested_npt_enabled(svm), false);
2117	if (ret)
2118		goto out_free;
```

`nested_svm_load_cr3()` can fail here (`svm/nested.c:720-721`):

```c
720	if (CC(!kvm_vcpu_is_legal_cr3(vcpu, cr3)))
721		return -EINVAL;
```

i.e. `vcpu->arch.cr3` carries bits above the guest MAXPHYADDR
(`cpuid.h:283-289`, `kvm_vcpu_is_legal_gpa()` vs `reserved_gpa_bits`).
The `goto out_free` at 2118 frees `ctl`/`save` and returns the error —
but by then the vCPU is already in guest mode (`enter_guest_mode()` ran
at `:866` via `nested_vmcb02_prepare_control()`), `current_vmcb` is
`vmcb02` (`svm_switch_vmcb()` at 2096), the L1 save area in `vmcb01` has
been overwritten from userspace (`svm_copy_vmrun_state()` at 2093), and
`nested_run_pending` may be `KVM_NESTED_RUN_PENDING_UNTRUSTED` (2086-2089).
`kvm_init_mmu()`/`kvm_mmu_new_pgd()` never ran (they are at
`nested.c:733-736`, past the failing check), so the MMU still describes
the pre-restore context while the vCPU claims to be running L2. A failed
`KVM_SET_NESTED_STATE` therefore does not fail atomically: a subsequent
`KVM_GET_NESTED_STATE` reports guest mode, and a subsequent `KVM_RUN`
enters L2 through `vmcb02` with a mismatched MMU context.

Making `vcpu->arch.cr3` illegal at this point is reachable before the
first `KVM_RUN` (the only time `KVM_SET_CPUID2` may still shrink
MAXPHYADDR, `cpuid.c:541-546` / `x86.h:128-131`): set sregs with a CR3
using a high bit (e.g. bit 40) under a 52-bit MAXPHYADDR, then re-issue
`KVM_SET_CPUID2` with MAXPHYADDR=36 (no `0x80000008` entry —
`cpuid_query_maxphyaddr()` defaults to 36 at `cpuid.c:473-485`), or
directly set sregs in PAE paging where `kvm_is_valid_sregs()` skips the
CR3 legality check entirely (`regs.c:560-569`: the check exists only in
the `EFER.LME && CR0.PG` branch; `__set_sregs_common()` then stores
`sregs->cr3` unchecked at `regs.c:601`).

**Contrast (VMX unwinds, SVM does not):** the VMX equivalent,
`nested_vmx_enter_non_root_mode()` with `from_vmentry=false`, on
`prepare_vmcs02()` failure goes to `vmentry_fail_vmexit_guest_mode` and
calls `leave_guest_mode(vcpu)` (`vmx/nested.c:3702-3706, 3765-3776`)
before returning. SVM has no equivalent unwind on this path.

**Fix direction:** validate before mutating — check
`kvm_vcpu_is_legal_cr3(vcpu, vcpu->arch.cr3)` alongside the other
pre-checks (before `svm_leave_nested()`/`nested_vmcb02_prepare_control()`
at 2079-2101, next to `nested_svm_check_vmcb01_save()` at 2057), or, on
the `load_cr3` failure, call `svm_leave_nested(vcpu)` (which already
does `leave_guest_mode()` + switch back to `vmcb01` +
`nested_svm_uninit_mmu_context()`, `svm/nested.c:1540-1571`) before
`out_free`. Pre-validation is preferable: it also prevents the
`vmcb01` save overwrite at 2093 on the failing path.

**Proof sketch (designed, not executed):** AMD host, nested SVM into an
L1 guest; inside L1, open `/dev/kvm`, create VM+vCPU with SVM CPUID,
`EFER.SVME` set, cap MAXPHYADDR at 48 via `0x80000008`, set sregs CR3
with bit 50 set in a mode that passes `kvm_is_valid_sregs()` (or shrink
MAXPHYADDR to 36 afterwards, before first run), then
`KVM_SET_NESTED_STATE` with `KVM_STATE_NESTED_GUEST_MODE` and a valid
VMCB template (capture one via a successful nested VMRUN +
`KVM_GET_NESTED_STATE` on a scratch vCPU, then replay it on a fresh vCPU
with the illegal CR3). Expected buggy result: ioctl returns `-EINVAL`,
but `KVM_GET_NESTED_STATE` on the same vCPU now succeeds / reports
`KVM_STATE_NESTED_GUEST_MODE`. The VMCB-template capture is the fiddly
part; everything else is deterministic. Related VMX observation (not
counted separately, lower confidence): `vmx_set_nested_state()` returns
`-EINVAL` at `vmx/nested.c:7016-7018` and `:7054-7055` *after*
`vmx_leave_nested()` + `enter_vmx_operation()` (7000-7008) have already
installed `vmxon_ptr` and cached a bogus-revision `vmcs12` — partial
state on error, but no guest-mode/MMU mismatch, so it is cosmetic by
comparison.

---

## 2. `KVM_SET_VCPU_EVENTS` applies state before returning `-EINVAL` — 3/5

**Location:** `arch/x86/kvm/x86.c:3042-3153`
(`kvm_vcpu_ioctl_x86_set_vcpu_events()`), called from the
`KVM_SET_VCPU_EVENTS` ioctl at `x86.c:3603-3614`.

(Re-read confirmed.)

```c
3045	if (events->flags & ~(KVM_VCPUEVENT_VALID_NMI_PENDING | ...))
3051		return -EINVAL;
...
3065	if ((events->exception.injected || events->exception.pending) &&
3066	    (events->exception.nr > 31 || events->exception.nr == NMI_VECTOR))
3067		return -EINVAL;
3069	process_nmi(vcpu);
...
3083	vcpu->arch.exception.injected = events->exception.injected;
3084	vcpu->arch.exception.pending  = events->exception.pending;
3085	vcpu->arch.exception.vector   = events->exception.nr;
...
3091	vcpu->arch.interrupt.injected = events->interrupt.injected;
3092	vcpu->arch.interrupt.nr       = events->interrupt.nr;
...
3111	if (events->flags & KVM_VCPUEVENT_VALID_SMM) {
3112	#ifdef CONFIG_KVM_SMM
3113		if (!!(vcpu->arch.hflags & HF_SMM_MASK) != events->smi.smm) {
3114			kvm_leave_nested(vcpu);
3115			kvm_smm_changed(vcpu, events->smi.smm);
3116		}
...
3127	#else
3128		if (events->smi.smm || events->smi.pending ||
3129		    events->smi.smm_inside_nmi)
3130			return -EINVAL;		/* state already applied above */
3131	#endif
...
3141	if (events->flags & KVM_VCPUEVENT_VALID_TRIPLE_FAULT) {
3142		if (!vcpu->kvm->arch.triple_fault_event)
3143			return -EINVAL;		/* state already applied above */
```

Two validations happen *after* the point of no return:

- **`VALID_TRIPLE_FAULT` without `KVM_CAP_X86_TRIPLE_FAULT_EVENT`**
  (3141-3143): rejects, but exception, interrupt, NMI-pending, SIPI
  vector and the whole SMM block (3111-3139, including
  `kvm_leave_nested()` + `kvm_smm_changed()` at 3114-3115) have already
  been committed. A VMM restoring a snapshot whose triple-fault-event
  capability negotiation differed gets `-EINVAL` *and* a vCPU whose
  event state (potentially including a full SMM transition) was changed
  underneath it.
- **`VALID_SMM` with SMM fields set on a `!CONFIG_KVM_SMM` build**
  (3128-3130): same shape — everything before line 3111 is already
  applied when the error is returned.

The same function shows the intended pattern 90 lines earlier:
`VALID_PAYLOAD` without `exception_payload_enabled` is rejected at
3053-3055, *before* any mutation. The fix is mechanical:
hoist both checks to the top of the function (next to the flag-mask
check at 3045), before `process_nmi()` at 3069. No behaviour change for
valid inputs.

**Proof sketch (designed, not executed; no nested virt needed):** on any
`/dev/kvm` host, create VM+vCPU (do *not* enable
`KVM_CAP_X86_TRIPLE_FAULT_EVENT`), then `KVM_SET_VCPU_EVENTS` with
`flags = KVM_VCPUEVENT_VALID_TRIPLE_FAULT`,
`exception.injected = 1`, `exception.nr = 14` (#PF, non-soft),
`interrupt.injected/nr` set. Buggy result: ioctl returns `-EINVAL`, but
`KVM_GET_VCPU_EVENTS` immediately afterwards reports the injected
exception/interrupt as installed. Deterministic, ~40 lines of C.

---

## 3. SEV `sev_send_update_data()` skips the firmware blob cap — 2/5

**Location:** `arch/x86/kvm/svm/sev.c:1718-1757`
(`sev_send_update_data()`), buffers at `:1753` and `:1757`.

(Re-read confirmed.)

```c
1734	if (!params.trans_len || !params.hdr_len)
1735		return __sev_send_update_data_query_lengths(kvm, argp, &params);
...
1753	hdr = kzalloc(params.hdr_len, GFP_KERNEL);
1754	if (!hdr)
1755		goto e_unpin;
1757	trans_data = kzalloc(params.trans_len, GFP_KERNEL);
```

`params` is a verbatim userspace copy (`copy_from_user` at 1729-1731);
`hdr_len`/`trans_len` are `__u32` and are checked only for non-zero.
Every sibling SEV command caps its blob (`SEV_FW_BLOB_MAX_SIZE` = 0x4000,
`include/linux/psp-sev.h:50`): `sev_send_start()` rejects
`session_len > SEV_FW_BLOB_MAX_SIZE` at `sev.c:1629`,
`sev_launch_measure()`/`sev_get_attestation_report()` at `:1179`/`:1550`,
and all other blob copies go through `psp_copy_user_blob()`, which
enforces the same cap (`drivers/crypto/ccp/sev-dev.c:2082-2083`, read
read-only to confirm). This command is the sole outlier, and it also
uses plain `GFP_KERNEL` instead of the `GFP_KERNEL_ACCOUNT` its siblings
use (`sev.c:1182, 1553, 1633`), so a multi-gigabyte `hdr_len` first
attempts a huge zeroed allocation before the PSP ever sees (and
rejects) the command. Impact is a transient kernel-memory allocation /
zeroing DoS by the `/dev/kvm` owner against its own SEV guest setup —
hence the low score — but the inconsistency is exactly the shape of
previous accepted "cap the length" fixes in this file.

**Fix direction:** reject `hdr_len`/`trans_len > SEV_FW_BLOB_MAX_SIZE`
with `-EINVAL` next to the existing non-zero check at 1737-1739 (the
firmware cannot consume larger blobs anyway), and switch both
allocations to `GFP_KERNEL_ACCOUNT` for consistency.

**Proof sketch (designed, not executed):** requires an AMD host with
SEV enabled and a live SEV guest (`sev_guest()` gate at `sev.c:1726`);
issue `KVM_MEMORY_ENCRYPT_OP` / `KVM_SEV_SEND_UPDATE_DATA` with
`hdr_len = trans_len = 0x40000000` and watch the allocation attempt
(vs. an immediate `-EINVAL` after the fix). Not reachable inside a
QEMU guest-of-guest (no virtualized PSP), so this is host-only and
scores lowest on feasibility.

---

## Checked and not findings (negative results)

To save the next hunter time, the following in-scope surfaces were read
and found correctly guarded on 2026-12-15:

- **Memslot GPA overflow:** `x86.c:10294` computes
  `base_gfn + npages - 1` unchecked, but common code rejects
  `guest_phys_addr + memory_size` wrap first
  (`virt/kvm/kvm_main.c:2085`, read read-only); `lpages >= 1` for all
  `CREATE`/`MOVE` paths (`mmu.h:364-370`), so `linfo[lpages-1]` at
  `x86.c:10232` cannot underflow.
- **CPUID setters:** `kvm_vcpu_ioctl_set_cpuid{,2}` (`cpuid.c:577-643`)
  bound `nent` before `vmemdup_array_user()`; the post-run
  equal-data-only path (`cpuid.c:541-546`, `kvm_cpuid_check_equal()`
  at `:178-207`) and immutable-feature-MSR same-value allowance
  (`msrs.c:2229-2232`) are consistent.
- **MSR io:** `msr_io()` rejects `nmsrs >= MAX_IO_MSRS` before sizing
  (`msrs.c:2289-2294`); `kvm_get_msr_index_list()` reports `-E2BIG`
  before copying indices (`msrs.c:355-356`).
- **MSR/PMU filters:** filter replacement is RCU/SRCU-correct
  (`msrs.c:2546-2552`, `pmu.c:1287-1303` — note the PMU setter's
  overloaded `filter` variable frees the *old* filter returned by
  `rcu_replace_pointer()` on success and the *new* one on early
  failure; correct). Bitmap size math cannot overflow for `__u32`
  `nmsrs` (`msrs.c:2497-2499`).
- **CPUID get paths:** `kvm_dev_ioctl_get_cpuid()` clamps `nent`
  (`cpuid.c:2013-2016`); `kvm_get_hv_cpuid()` clamps to its fixed
  10-entry table (`hyperv.c:2810-2814`); TDX `tdx_read_cpuid()`
  bounds `*entry_index` before every write (`vmx/tdx.c:2712-2713`).
- **APIC timer math:** the `KVM_CAP_X86_APIC_BUS_CYCLES_NS` setter's
  overflow guard (`x86.c:4239-4242`) is exactly what
  `tmict_to_ns()` (`lapic.c:2139-2143`) needs for
  `U32_MAX * bus_cycle_ns * 128` to fit in `u64`.
- **Nested MSR switch lists:** counts are capped by
  `nested_vmx_check_msr_switch()` (`vmx/nested.c:971-991`) before
  `nested_msr_store_list_has_msr()` (`:1218-1234`) or the load/store
  loops (`:1105-1216`, both `WARN_ON_ONCE`-capped) consume them.
- **PIT/IOAPIC/PIC state restore:** fixed-size `memcpy` restores with
  fixed channel/pin loop bounds (`i8254.c:664-708`, `ioapic.c:770-781`,
  `irq.c:618-647`); no userspace-indexed arrays.
- **Teardown refcounting:** `kvm_arch_destroy_vm()` frees the MSR/PMU
  filters and APIC map only after `kvm_destroy_vcpus()`
  (`x86.c:10135-10142`), and vCPU fds hold `kvm` references, so no
  x86-specific filter/map UAF vs. concurrent vCPU ioctls was found;
  Xen poll-timer teardown is `timer_delete_sync()`'d in
  `kvm_xen_destroy_vcpu()` (`xen.c:2397`) before the vCPU is freed.
- **SEV guest_len page-straddle arithmetic** (`sev.c:1742-1744`,
  `:1917`): the `guest_len > PAGE_SIZE` clause rejects first, so the
  `guest_len + offset` wrap case is unreachable.
