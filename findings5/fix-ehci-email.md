# EHCI companion_store INT_MIN email — 2026-12-15

## Deliverable

- Email: `report/usb-ehci-email.txt` (69 lines, LF only, no trailing
  whitespace on any line)
- Subject (byte-identical to the patch file subject):
  `[PATCH] usb: ehci-hub: reject INT_MIN in companion_store`
- Sources read first: `patches/usb-ehci-companion-fix.patch` (full),
  `report/lib-bitmap-email.txt` (format precedent),
  `findings5/fix-ehci-patch.md`, `findings5/fix-ehci-harness.md`.
- No other files modified; nothing committed/pushed/built/run by this
  task (downloads + text verification only). Scratch was confined to
  `artifacts/tmp-ehemail/` and removed after verification.

## MAINTAINERS lookup (`linux/MAINTAINERS`, verified by reading the entries)

The task expectation ("Greg Kroah-Hartman + linux-usb") is only half of
the picture. Two overlapping entries cover `drivers/usb/host/ehci-sysfs.c`:

1. Specific entry — `USB EHCI DRIVER` (MAINTAINERS:28938-28943):

   ```
   USB EHCI DRIVER
   M:	Alan Stern <stern@rowland.harvard.edu>
   L:	linux-usb@vger.kernel.org
   S:	Maintained
   F:	Documentation/usb/ehci.rst
   F:	drivers/usb/host/ehci*
   ```

2. Broad entry — `USB SUBSYSTEM` (MAINTAINERS:29136-29149):

   ```
   USB SUBSYSTEM
   M:	Greg Kroah-Hartman <gregkh@linuxfoundation.org>
   L:	linux-usb@vger.kernel.org
   S:	Supported
   F:	drivers/usb/            (among other paths)
   ```

So Greg Kroah-Hartman is **not** in the EHCI-specific entry (Alan Stern
is), but he **is** a maintainer of the file via the broad
`drivers/usb/` entry, with the same `linux-usb@vger.kernel.org` list.
Following the precedent in `report/lib-bitmap-email.txt` (specific
maintainer as To, overlapping maintainer + list as Cc), the email uses:

```
To: Alan Stern <stern@rowland.harvard.edu>
Cc: Greg Kroah-Hartman <gregkh@linuxfoundation.org>,
    linux-usb@vger.kernel.org
```

(`scripts/get_maintainer.pl` produced no output in this environment, so
this lookup is from reading the two MAINTAINERS entries directly.)

## Duplicate status

Wave-5 lore check is clean: the `ehci` + `companion_store` lore query
returned 2 irrelevant hits, no duplicate of this fix. (As reported by
the wave-5 lore sweep; not re-run by this task.)

## Evidence — GitHub Actions run 49491561162

Run: https://github.com/thisisforlearn/kproof/actions/runs/49491561162
— conclusion `success`; 20/20 jobs green, including both `ehci
baseline` and `ehci patched` (verified from the run jobs JSON).
Artifacts `serial-ehci-baseline` and `serial-ehci-patched` were
downloaded with `gh run download` into `artifacts/tmp-ehemail/`
(`TMP`/`TEMP` pointed at `artifacts/tmp`); serial logs are 37277
(baseline) and 37501 (patched) bytes. Exact relevant lines:

Baseline (`serial-ehci-baseline`):

```
KPROOF-REPRO: companion-attr-found path=/sys/bus/pci/devices/0000:00:04.0/companion device=0000:00:04.0
KPROOF-REPRO: companion write attempt returned rc=1
KPROOF-REPRO: companion write errno: [ehci-write: write failed: No such file or directory]
KPROOF-REPRO: still alive after the companion write attempt
KPROOF-REPRO: done
```

Patched (`serial-ehci-patched`):

```
KPROOF-REPRO: companion-attr-found path=/sys/bus/pci/devices/0000:00:04.0/companion device=0000:00:04.0
KPROOF-REPRO: companion write attempt returned rc=1
KPROOF-REPRO: companion write errno: [ehci-write: write failed: Invalid argument]
KPROOF-REPRO: still alive after the companion write attempt
KPROOF-REPRO: done
```

Accurate description (as written in the email Testing paragraph):

- The write rc (`rc=1`) does not discriminate — both legs fail the
  write. The errno text from the harness-side helper does: baseline
  "No such file or directory" (`-ENOENT`, the `strerror` text for
  ENOENT printed by the helper), patched "Invalid argument"
  (`-EINVAL`).
- Baseline mechanism: the negation overflows (UB, code-traced) and
  wraps; the resulting `INT_MIN` fails the range check with `-ENOENT`
  instead of the intended `-EINVAL`-class reject. With the patch,
  `INT_MIN` is rejected with `-EINVAL` before the negation.
- **No UBSAN report for `ehci-sysfs.c` was observed in either leg**
  (grep for `ehci-sysfs` in both serial logs: 0 hits; unrelated
  early-boot UBSAN lines in `lib/sort.c`/`lib/string.c`/etc. are
  present in both). The email therefore does **not** claim a UBSAN
  report was observed: UBSAN did not report under clang -O2 optimizer
  folding, so the errno discrimination above is the observed oracle.
  (This is consistent with `findings5/fix-ehci-harness.md`, which
  designed the checker around a UBSAN report that the actual run did
  not produce for this site; the legs still went green on the
  attr-found/rc/done + errno-text evidence.)
- The EHCI write helper and guest driver are harness-side (kproof
  repo), not part of this patch — stated in the Testing paragraph.

## Email construction

Assembled programmatically from `patches/usb-ehci-companion-fix.patch`
(subject line, body lines, `Signed-off-by:`, and the `---` onward tail
taken directly from the patch file) so no transcription drift is
possible, in the `report/lib-bitmap-email.txt` layout:

```
To: / Cc:            (see MAINTAINERS above)
Subject:             verbatim from patch
<blank>
<patch body verbatim, 20 lines>
<blank>
Testing: ...         (single paragraph, <=75 cols, see below)
<blank>
Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>
---                  <diffstat + diff, byte-identical to patch>
```

Testing paragraph cites run 49491561162 with its URL, the harness-side
helper, exact serial fragments (each fragment verified present as a
substring of the corresponding serial log: attr-found path and
`companion write attempt returned rc=1` and `KPROOF-REPRO: done` in
both logs; `write failed: No such file or directory` baseline-only;
`write failed: Invalid argument` patched-only), the honest
UB/code-traced + no-UBSAN-observed wording, `checkpatch --strict:
0 errors` (per `findings5/fix-ehci-patch.md` validation; the patched
leg's CI checkpatch step also passed in this run),
`git apply --check clean`, and the harness URL
https://github.com/thisisforlearn/kproof.

## Verification (scripted, against the patch file and both serial logs)

- Subject: email Subject line == patch Subject line — match.
- Body: patch body (20 lines between Subject blank and Signed-off-by)
  == email body prefix before Testing — verbatim, match.
- Tail: email lines from `---` onward (17 lines: diffstat + full diff)
  == patch lines from `---` onward — byte-identical (line-wise after
  LF normalisation; the patch tail includes the final unterminated
  context line, reproduced exactly).
- Diff section (`diff --git` onward) equal patch vs email — match.
- Lengths: 0 lines over 75 cols excluding diff headers
  (`diff --git`/`index`/`--- a/`/`+++ b/`); maximum line length over
  all lines is 74, so the email satisfies <=75 throughout.
- `Signed-off-by: Vaibhav Agarwal <contectforbusiness@proton.me>`
  present exactly once, verbatim.
- File hygiene: 0 CR bytes (LF only), 0 trailing-whitespace lines.
