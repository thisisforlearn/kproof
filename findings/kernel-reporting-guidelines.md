# Kernel bug reporting & patch submission guidelines

Condensed from the official kernel documentation (docs.kernel.org, kernel docs 7.4.0-rc6, fetched 2026-12-08).
Source URLs are cited next to each rule. The four documents used:

- **RI** = https://docs.kernel.org/admin-guide/reporting-issues.html
- **SP** = https://docs.kernel.org/process/submitting-patches.html
- **SC** = https://docs.kernel.org/process/submit-checklist.html
- **EC** = https://docs.kernel.org/process/email-clients.html
- **SKR** = https://docs.kernel.org/process/stable-kernel-rules.html

---

## 1. Checklist

### 1.1 Before you report or send anything

- [ ] **Test the latest upstream code first.** Reports against old or vendor kernels "often get rejected or ignored"; use a mainline kernel (latest stable is an acceptable fallback, longterm/LTS is unsuitable for the initial report). (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Use a vanilla, unmodified build.** No vendor patches, no out-of-tree modules. Disable DKMS/akmods and similar mechanisms that build add-on modules behind your back; uninstall or blacklist the offending module and reboot. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Check the taint flag.** `cat /proc/sys/kernel/tainted` must return `0`; an Oops log must show `Not tainted` at the end of the `CPU:` line. Eliminate the cause of the taint (prior Oops, proprietary module, staging module) before reporting. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Search for existing reports first** in LKML (https://lore.kernel.org/lkml/), the subsystem list archive, the stable list (https://lore.kernel.org/stable/) and bugzilla.kernel.org. If one exists, join the discussion instead of sending a new report. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **One issue per report/patch.** Report each problem separately unless the issues are strongly entangled. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Reproduce it.** One-off errors may be cosmic rays or faulty hardware; make sure it is the kernel, not the environment (overclocking, bad RAM, damaged filesystem, a coincident hardware failure, other software updated at the same time). (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **For regressions, bisect if you can** (`git bisect`, see Documentation/admin-guide/bug-bisect.rst). If you cannot, at least name the last working and first broken mainline version. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Security issues:** read Documentation/process/security-bugs.rst first; do not CC public lists for embargoed issues, and never post reproducers/exploits publicly. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)

### 1.2 Subject format

- [ ] **Bug report:** a short, descriptive title; on top of it a one-sentence summary and a normal-length paragraph, then the details. Subject, first sentence and first paragraph decide whether anyone reads on. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Regression:** the subject must start with `[REGRESSION]`. If bisected, append the title of the culprit change as the second part of the subject and mention its commit id in the body. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Patch:** canonical form `[PATCH M/N] subsystem: summary phrase`, e.g. `[PATCH 2/5] ext2: improve scalability of bitmap searching`, `[PATCH v2 01/27] x86: fix eflags tracking`, `[PATCH v2] sub/sys: Condensed patch summary`. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Patch summary:** no more than 70-75 characters, describes both *what* changes and *why* it may be needed, never a filename, never identical across a series. It becomes the globally unique identifier in `git log`. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Always include `[PATCH]`** so developers can tell patches from discussion; `git send-email` does this automatically. Version tags (`v2`), `RFC` and `M/N` numbering go inside the brackets. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Resend without changes:** `[PATCH Vx RESEND] sub/sys: Condensed patch summary`; do **not** use RESEND for a modified version. (SP: https://docs.kernel.org/process/submitting-patches.html)

### 1.3 Required dmesg / config / environment info

Each report should always include: (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)

- [ ] `cat /proc/version` output (kernel version + compiler).
- [ ] The distribution (`hostnamectl | grep "Operating System"`).
- [ ] CPU architecture and OS (`uname -mi`).
- [ ] The latest kernel version you reproduced with, and how to reproduce the issue step by step.
- [ ] `.config` and full `dmesg` **made available via a public link** (your site, a paste service, a bugzilla ticket) -- not pasted or attached in full. They should stay online for years.
- [ ] `dmesg` must start with the `Linux version ...` line; if it does not, early boot messages were already lost -- use `journalctl -b 0 -k`, or reboot, reproduce and capture `dmesg` immediately.
- [ ] For panics/Oops/warnings/BUGs: include the message, and decode it with `scripts/decode_stacktrace.sh` if possible (build with `CONFIG_KALLSYMS`, `CONFIG_DEBUG_KERNEL`, `CONFIG_DEBUG_INFO`). An undecoded report is still better than none.
- [ ] For regressions: the bisection result (commit id + subject), or at least the last-good / first-bad versions. CC `regressions@lists.linux.dev`.
- [ ] Hardware and software context when relevant: exact machine model, `lspci -nn` (or `lspci -vvv`), `/proc/cpuinfo`, `/proc/modules`, libdrm/Mesa/compiler versions, filesystem tool versions, `alsa-info.sh`, etc.

### 1.4 Plain-text-only rules

- [ ] **No MIME, no HTML, no compression, no attachments -- just plain text.** Send the patch inline in the message body. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **ASCII or UTF-8 encoding only.** (EC: https://docs.kernel.org/process/email-clients.html)
- [ ] **No `format=flowed`**; it introduces unwanted line breaks. (EC: https://docs.kernel.org/process/email-clients.html)
- [ ] **No automatic word wrapping.** The client must not reflow lines or modify tabs/spaces, including leading/trailing whitespace. (EC: https://docs.kernel.org/process/email-clients.html)
- [ ] **No PGP/GPG signatures on mail containing patches** -- they break the scripts that apply patches. (EC: https://docs.kernel.org/process/email-clients.html)
- [ ] **Keep threading headers** (`References:` / `In-Reply-To:`) so the discussion stays grouped. (EC: https://docs.kernel.org/process/email-clients.html)
- [ ] **Avoid copy-paste**; tabs usually turn into spaces. Insert the file instead.
- [ ] **Test it:** send the patch to yourself, save it raw, and apply it with `git am` or `patch` before sending it to a list. (EC: https://docs.kernel.org/process/email-clients.html)
- [ ] **Use a mailer that does not mangle patches**; Gmail's web client, for example, converts tabs to spaces and wraps lines, so it does not work. (EC: https://docs.kernel.org/process/email-clients.html)

### 1.5 Reply style (bottom-posting)

- [ ] **Top-posting is strongly discouraged.** Use trimmed, interleaved (inline) replies under the quoted text they answer. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Trim unneeded quotations**; keep only what is relevant to your answer. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Reply in public with "Reply-all"** so the lists and everyone involved stay in the loop and the thread stays intact; only go private when asked to or when sending sensitive data (and say in public that you did). (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Exception:** when sending a friendly reminder after weeks of silence, a full quote below your short text ("TOFU") is acceptable, since recipients then have the original at hand. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Answer review comments.** Ignoring reviewers "is a good way to get ignored in return". (SP: https://docs.kernel.org/process/submitting-patches.html)

### 1.6 Inline patch, never attachment

- [ ] **All patches go inline in the mail body.** The easiest and strongly recommended way is `git send-email` (tutorial: https://git-send-email.io). (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Never attach the patch as a MIME attachment**, compressed or not. A MIME attachment often arrives non-plain-text, cannot be commented on inline, and "takes Linus a bit more time to process, decreasing the likelihood of your MIME-attached change being accepted". (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Attachments are generally frowned upon** even as `text/plain`; the sole exception is when your mailer mangles inline patches and someone asks you to resend using MIME. (EC: https://docs.kernel.org/process/email-clients.html) (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Don't substitute a link for the patch** -- the patch must be in the mail itself.

### 1.7 Exact meaning of the tags

- [ ] **Signed-off-by:** `Signed-off-by: Name <email>` -- certifies the Developer's Certificate of Origin 1.1: you created the work or have the right to pass it on under the open-source license. Use a real identity (no anonymous contributions); `git commit -s` adds it. The first SoB signals primary authorship; later SoBs are people in the delivery path. The chain must reflect the real route of the patch, and the **last SoB must always be the developer submitting the patch**. Reverts also need it (`git revert -s`). (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Reported-by:** credits the person who found and reported a bug -- "it hopefully inspires them to help us again in the future". Intended for bugs, not feature requests. Follow it with `Closes:` pointing at the report (or `Link:` if the patch fixes only part of it). (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Tested-by:** the patch "has been successfully tested (in some environment) by the person named"; it tells maintainers testing happened, helps find testers for future patches and gives credit. Requires the tester's explicit permission. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Fixes:** `Fixes: <12+ hex chars> ("<oneline summary of the broken commit>")` -- indicates the patch fixes a bug in that previous commit. It helps reviewers see where the issue originated and helps the stable team decide which stable versions need the fix. It is the preferred way to indicate a fixed bug. Keep it on one line (tags are exempt from the 75-column wrap). It does **not** replace `Cc: stable@vger.kernel.org`. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Cc: stable:** `Cc: stable@vger.kernel.org` goes in the **sign-off area of the patch** (not as an email recipient) when the patch fixes a severe bug in a released kernel. Option 1 (tag in the mainline patch) is strongly preferred: once mainlined, the patch is applied to stable automatically. (SP: https://docs.kernel.org/process/submitting-patches.html) (SKR: https://docs.kernel.org/process/stable-kernel-rules.html)
  - Stable rules: the fix (or an equivalent) must already exist in mainline, be obviously correct and tested, be at most 100 lines with context, follow submitting-patches rules, and fix a real bug that bothers people (oops, hang, data corruption, security issue, hardware quirk, build error) or add a device ID. No theoretical race conditions, no trivial spelling/whitespace fixes. (SKR: https://docs.kernel.org/process/stable-kernel-rules.html)
  - Extra instructions via shell-style comments: `Cc: <stable@vger.kernel.org> # 3.3.x` (apply from that version on), `# 3.3.x: a1f84a3: sched: Check for idle` (prerequisite cherry-picks), `# after -rc3` (delay), `# see patch description, needs adjustments for <= 6.3`. (SKR: https://docs.kernel.org/process/stable-kernel-rules.html)
  - `Cc: stable@kernel.org` instead when fixing an unpublished vulnerability -- mail to it is not delivered anywhere. `Cc: <stable+noautosel@kernel.org> # reason` makes the stable tools ignore the change. (SKR: https://docs.kernel.org/process/stable-kernel-rules.html)
- [ ] **Reviewed-by / Acked-by / Suggested-by / Co-developed-by:** Reviewed-by is a technical review vouching for appropriateness and readiness; Acked-by records approval by a stakeholder/maintainer who may not have reviewed in depth; Suggested-by credits an idea; Co-developed-by denotes co-authorship and must be immediately followed by that co-author's Signed-off-by. (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Permission rule:** every tag except `Cc:`, `Reported-by:` and `Suggested-by:` needs the person's explicit permission. Those three are OK without it if the person contributed publicly under that name/email (lore archives or commit history). Do not expose private bugzilla email addresses. (SP: https://docs.kernel.org/process/submitting-patches.html)

### 1.8 Finding recipients with scripts/get_maintainer.pl

- [ ] **Run it from a kernel source tree:** `./scripts/get_maintainer.pl -f drivers/net/wireless/ath/ath10k*` (also accepts patch filenames). (RI: https://docs.kernel.org/admin-guide/reporting-issues.html) (SP: https://docs.kernel.org/process/submitting-patches.html)
- [ ] **Add `--git`** to also look at recent commit history for people who worked on the code -- but use those results carefully, they can point to unrelated tree-wide cleanup authors. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Read the output types:** send to the maintainers/supporters, CC the most specific mailing list plus LKML (`linux-kernel@vger.kernel.org`). Do not send to every address the script prints. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **If the script is not available, read MAINTAINERS:** `M:` maintainer, `L:` list, `S:` status (Supported/Maintained good; Obsolete/Odd Fixes/Orphan bad), `bugs:` subsystem tracker, `T:` maintainer tree, `Files:` covered paths. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Find the driver path** if unsure: `lspci -k`, or `modinfo <module> | grep filename` / `realpath --relative-to=/sys/module/ /sys/class/net/<if>/device/driver/module`. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- [ ] **Do not spam** unrelated lists or people, and avoid mailing Linus directly -- very few patches go through him. `linux-kernel@vger.kernel.org` is the list of last resort. (SP: https://docs.kernel.org/process/submitting-patches.html)

### 1.9 What makes maintainers ignore (or reject) an email

- Reporting against an old, vendor or heavily modified kernel, or without retesting mainline -- the docs explicitly warn reports "often get rejected or ignored". (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- A tainted kernel, third-party/DKMS modules, or not ruling out hardware/environment causes. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- A duplicate of an existing report, or several unrelated issues bundled in one report. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- Missing reproducer, dmesg, `.config`, kernel/distro/architecture version. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- Patches that are attachments, MIME, HTML, compressed, word-wrapped or tab-mangled -- they cannot be quoted and applied. (SP: https://docs.kernel.org/process/submitting-patches.html) (EC: https://docs.kernel.org/process/email-clients.html)
- Style violations -- "Failure to do so simply wastes the reviewers time and will get your patch rejected, probably without even being read". Run `scripts/checkpatch.pl`. (SP: https://docs.kernel.org/process/submitting-patches.html)
- A patch without a convincing problem statement, or that mixes unrelated changes / solves more than one problem. (SP: https://docs.kernel.org/process/submitting-patches.html)
- Ignoring review comments, or replying off-list / top-posting. (SP: https://docs.kernel.org/process/submitting-patches.html) (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- Wrong recipients (e.g. only a general list, no subsystem maintainer). (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)
- Not answering requests for data or testing in a timely manner. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)

### 1.10 Patch readiness (submit-checklist highlights)

- [ ] `scripts/checkpatch.pl` clean (justify every remaining violation); sparse clean; `make checkstack` checked. (SC: https://docs.kernel.org/process/submit-checklist.html)
- [ ] Builds cleanly with the modified `CONFIG` options `=y`, `=m` and `=n`; passes `allnoconfig` and `allmodconfig`; builds with `O=builddir`; no new compiler/linker warnings. (SC: https://docs.kernel.org/process/submit-checklist.html)
- [ ] At least compile-tested on another architecture (different word size/endianness is best). (SC: https://docs.kernel.org/process/submit-checklist.html)
- [ ] Tested with debug options enabled (`CONFIG_PREEMPT`, `CONFIG_DEBUG_PREEMPT`, `CONFIG_SLUB_DEBUG`, `CONFIG_DEBUG_PAGEALLOC`, `CONFIG_DEBUG_MUTEXES`, `CONFIG_DEBUG_SPINLOCK`, `CONFIG_DEBUG_ATOMIC_SLEEP`, `CONFIG_PROVE_RCU`, `CONFIG_DEBUG_OBJECTS_RCU_HEAD`), with and without `CONFIG_SMP`/`CONFIG_PREEMPT`, all lockdep features on, and with slab/page-allocation fault injection. (SC: https://docs.kernel.org/process/submit-checklist.html)
- [ ] Tested against the latest linux-next tag. (SC: https://docs.kernel.org/process/submit-checklist.html)
- [ ] New user-visible APIs/config entries documented (`Documentation/`, `Documentation/ABI/`, kernel-doc); uAPI changes CC `linux-api@vger.kernel.org`. (SC: https://docs.kernel.org/process/submit-checklist.html)
- [ ] `git format-patch --base=auto` (or a manual `base-commit:` trailer) so reviewers/CI know the base tree. (SP: https://docs.kernel.org/process/submitting-patches.html)

---

## 2. Copy-paste-ready skeletons

### (a) Bug report email

```
Subject: [REGRESSION] <subsystem/driver>: <short symptom> since <version>

Hi all,

<One sentence: what breaks, where, and since when.>

<One normal-length paragraph: what happens, what you expected, who is
affected and how bad it is. Keep it short; details go below.>

Environment
-----------
- Kernel:   <output of `cat /proc/version`>
- Distro:   <output of `hostnamectl | grep "Operating System"`>
- Arch/OS:  <output of `uname -mi`>
- Taint:    <output of `cat /proc/sys/kernel/tainted`>  (0 = not tainted)
- Hardware: <exact machine model; `lspci -nn` for the affected device>
- Driver:   <module / path in the kernel tree>
- Kernel source: vanilla mainline <version> (no DKMS or vendor modules)

How to reproduce
----------------
1. ...
2. ...
3. ...

Expected result
---------------
...

Actual result
-------------
...

Kernel log (trimmed; full dmesg and .config at the links below)
--------------------------------------------------------------
[   12.345678] BUG: ...
[   12.345679] Call Trace:
[   12.345680]  <function>+0x.../0x...
...

Bisection (if performed)
------------------------
first bad commit: <12+ hex chars> ("<commit subject>")
last good: <version>   first bad: <version>

Links
-----
Full dmesg: <URL>
.config:    <URL>
(Do not attach these files -- upload them and link.)

Thanks,
<Your Name>
<your@email>
```

Notes: add `[REGRESSION]` only for regressions; if bisected, put the culprit's title after the prefix. CC the subsystem list, LKML, and `regressions@lists.linux.dev` for regressions. (RI: https://docs.kernel.org/admin-guide/reporting-issues.html)

### (b) [PATCH] email

```
Subject: [PATCH] <subsystem>: <imperative summary, <= 70-75 chars>

From: <Author Name> <author@example.com>     (only if you are not the author)

<Problem statement: what is broken, the user-visible impact, and how it
manifests. Quote a trimmed dmesg/oops if relevant. Explain why the change
is needed before explaining what it does.>

<What the patch does about it, in plain English, in imperative mood
("make xyzzy do frotz", not "I changed ...").>

Closes: https://lore.kernel.org/<message-id>   (if it fixes a public report)
Fixes: 0123456789ab ("<oneline summary of the broken commit>")
Cc: stable@vger.kernel.org # <e.g. 6.1+>       (only if stable rules apply)
Reported-by: <Reporter Name> <reporter@example.org>
Tested-by: <Tester Name> <tester@example.org>
Signed-off-by: <Your Name> <you@example.com>
---
v2: <what changed since v1>; v1: https://lore.kernel.org/<...>

 drivers/foo/bar.c | 12 ++++++------
 1 file changed, 6 insertions(+), 6 deletions(-)

diff --git a/drivers/foo/bar.c b/drivers/foo/bar.c
index 0123456..89abcde 100644
--- a/drivers/foo/bar.c
+++ b/drivers/foo/bar.c
@@ -10,7 +10,7 @@ static int foo_probe(struct device *dev)
 	...
```

Notes: generate with `git format-patch` and send with `git send-email`; the `---` marker ends the changelog, so put the diffstat and version notes below it. Subject tags: `[PATCH v2 M/N]`. (SP: https://docs.kernel.org/process/submitting-patches.html)

---

## 3. Condensed quick reference

| Item | Rule | Source |
|---|---|---|
| Bug subject | `[REGRESSION]` prefix for regressions; otherwise a short descriptive title | https://docs.kernel.org/admin-guide/reporting-issues.html |
| Patch subject | `[PATCH M/N] subsystem: summary phrase`, <= 70-75 chars | https://docs.kernel.org/process/submitting-patches.html |
| Always send | `/proc/version`, distro, `uname -mi`, reproducer, dmesg + .config via link | https://docs.kernel.org/admin-guide/reporting-issues.html |
| Format | Plain text, ASCII/UTF-8, no HTML/MIME/attachments, no flowed text, no wrapping | https://docs.kernel.org/process/submitting-patches.html |
| Patch delivery | Inline in the body, `git send-email`, never an attachment | https://docs.kernel.org/process/submitting-patches.html |
| Replies | Bottom/interleaved, trimmed quotes, Reply-all | https://docs.kernel.org/process/submitting-patches.html |
| Stable | `Cc: stable@vger.kernel.org` in the sign-off area; Fixes: helps but does not replace it | https://docs.kernel.org/process/stable-kernel-rules.html |
| Recipients | `scripts/get_maintainer.pl -f <path>` (+ `--git`); maintainers + specific list + LKML | https://docs.kernel.org/admin-guide/reporting-issues.html |
