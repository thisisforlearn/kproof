# Initramfs unpacking hunt — cpio parser + decompressor wrappers

Date: 2026-12-11. Tree: `D:\bugs-in-linux\linux` (HEAD `36727e33d`, shallow snapshot).
Scope read: `init/initramfs.c`, `init/initramfs_internal.h`, `init/initramfs_test.c`
(recent regression tests, for dedup), `include/linux/initrd.h`,
`lib/decompress.c`, `lib/decompress_inflate.c`, `lib/decompress_unlz4.c`,
`lib/decompress_unxz.c`, `lib/decompress_unzstd.c`, `lib/decompress_unlzo.c`,
`lib/decompress_unlzma.c`, `lib/decompress_bunzip2.c`,
`include/linux/decompress/generic.h`. No builds/runs; static audit only.

Threat-model caveat (applies throughout): a fully attacker-controlled initrd can
already place an arbitrary `/init`, so findings whose only impact is "crafted
archive creates/deletes a file" score low on security value. The mergeable
angles are (a) memory-safety/OOB, (b) truncated/corrupt archives (bit-rot,
partially transferred cloud initrd, mixed trusted built-in + less-trusted
external initrd) being silently accepted instead of rejected, and
(c) deterministic silent loss of entries that the kernel's own uncompressed
path/tests treat as valid. Scores below are mergeability 1–5, not severity.

Common QEMU harness for boot candidates: x86_64 (i386 where stated),
`CONFIG_BLK_DEV_INITRD=y`, all `CONFIG_DECOMPRESS_*=y`, `CONFIG_BLK_DEV_RAM=n`
(so external-initrd errors print `Initramfs unpacking failed: ...` instead of
the `/initrd.image` fallback, `init/initramfs.c:738-744`), `-initrd crafted.bin`,
guest `/init` = busybox `sh` script extracted first that `ls -l`s the victim
paths, prints file sizes/contents, then `poweroff -f`. Serial diff between
"actual" and "fixed" is the signature.

newc header layout used below (110 bytes, `init/initramfs_internal.h:6`):
`"070701"` + 13 × `%08x` fields in order ino, mode, uid, gid, nlink, mtime,
filesize, devmajor, devminor, rdevmajor, rdevminor, namesize, csum
(`init/initramfs.c:198-222`), then name (namesize incl. NUL) padded to 4 bytes
(`N_ALIGN`, `init/initramfs.c:77`), then filesize bytes padded to 4.

---

## C1. Uncompressed archive truncated mid-entry is silently accepted (no EOF state check)

- **Mergeability: 4/5.** Benefit class: integrity/reliability (corrupt-media
  acceptance), trivially CI-testable via existing `init/initramfs_test.c`.
- **Evidence:** the uncompressed loop in `unpack_to_rootfs`
  (`init/initramfs.c:542-556`) exits when `len==0` and returns `message`
  (NULL) at `init/initramfs.c:577-581` with **no final state check**.
  Partial-consumption states return 1 ("need more data") from
  `do_collect` (`:282-283`), `do_skip` (`:324-327`) and `do_copy`
  (`:437-443`), but at EOF nobody converts that into `error("truncated ...")`.
  The compressed path *does* check `state != Reset` after decompression
  (`:571-572`), so compressed and uncompressed handling of the same truncated
  payload differ.
- **Crafted bytes:** valid entry 1 = guest `/init` script. Entry 2:
  magic `070701`, ino `00000001`, mode `000081a4` (REG|0644),
  uid/gid/nlink `00000000/00000000/00000001`, mtime `00000001`,
  **filesize `00000064` (100)**, dev `00000001/00000001`, rdev `0/0`,
  namesize `00000006` (`"mark\0"`+pad), csum `0`; name `mark\0` padded to
  4; then only 4 data bytes `"ASDF"` and EOF (120 bytes total for the entry,
  no trailer). Variant B: EOF after 50 of 110 header bytes.
- **Trigger/signature:** boot with above as external initrd. Actual:
  `do_name` pre-truncates the file to 100 bytes (`vfs_truncate`,
  `:403-404`), `do_copy` writes 4 bytes and waits for more (`:438-442`),
  loop ends, **no error printed**, `/init` runs and reports
  `mark` size 100, first 4 bytes `ASDF`, remainder zero-filled.
  Fixed: serial shows `Initramfs unpacking failed: truncated initramfs`
  (or a panic for built-in initramfs via `panic_show_mem`, `:726-727`).
- **Fix sketch:** after the loop, before `dir_utime()` (`:577`), reject
  incomplete states while preserving intentional behaviours (missing
  TRAILER is accepted by design, see Rejected below; empty built-in
  archive `len==0` must succeed):
  `if (state != Reset && state != Start) error("truncated initramfs");`
  with `Start` accepted only as a clean entry boundary (see C4).
  Add KUnit cases: truncated data (above), truncated header, plus existing
  no-trailer complete-entry cases must still pass.

## C2. gzip wrapper reports `pos = end + 8` unchecked; `unpack_to_rootfs` length underflows

- **Mergeability: 4/5.** Benefit class: OOB read / hang from crafted
  compression trailer truncation; one-line bounds check in the caller.
- **Evidence:** `lib/decompress_inflate.c:170-183` — raw inflate
  (`zlib_inflateInit2(strm, -MAX_WBITS)`, `:133`) returns `Z_STREAM_END`
  at the end of the deflate stream without ever reading/verifying the
  8-byte gzip CRC32+ISIZE trailer, then unconditionally sets
  `*pos = strm->next_in - zbuf + 8` (`:182-183`, comment "add + 8 to skip
  over trailer"). If the trailer is absent/truncated, `*pos > len`.
  Caller `init/initramfs.c:573-575` does `buf += my_inptr; len -= my_inptr;`
  with no validation — `len` (unsigned long) underflows to ~2^64, and the
  next iteration dereferences `*buf` (`:544`, `:551`) far past
  `initrd_end`. (`my_inptr` is also never reset between archives, `:508`.)
- **Crafted bytes:** payload = complete cpio (one REG entry + `TRAILER!!!`,
  so parser state is `Reset` and no error is pending) →
  gzip header `1f 8b 08 00 00000000 00 ff`, raw deflate stream
  (python: `zlib.compressobj(wbits=-15)`, `Z_FINISH`), **omit the 8-byte
  trailer entirely**, EOF. Variant: include only 1–7 trailer bytes.
- **Trigger/signature:** QEMU `-initrd` with the above (gzip enabled).
  Actual: gunzip returns 0, serial stops after `Unpacking initramfs...` /
  `Detected gzip compressed data` — hang or paging fault in
  `unpack_to_rootfs` while byte-walking garbage with the underflowed huge
  `len` (`:551-555`), `/init` never runs. Fixed: immediate clean
  `Initramfs unpacking failed: ...` and boot proceeds to fallback/no-init
  panic quickly (timeout-distinguishable).
- **Fix sketch:** (1) in `unpack_to_rootfs`, validate
  `my_inptr <= len` (and `>= 0`) before adjusting `buf/len`, else
  `error("decompressor returned invalid position")`, initialise
  `my_inptr = 0` per iteration; (2) in `__gunzip`, only skip the trailer
  if 8 bytes remain (`strm->avail_in >= 8` accounting), else error
  "truncated gzip trailer". CRC/ISIZE verification is a separable,
  historically-rejected-for-preboot change — the bounds fix is the
  mergeable core. Other wrappers audited (xz `in_used`, zstd `in_pos`,
  lzo `posp`, lz4 `posp`, bunzip2 `inbufPos`) return `pos <= len` on
  success; gzip is the outlier.

## C3. Hardlink hash is poisoned by a failed first creation; later entries silently dropped

- **Mergeability: 3/5.** Benefit class: silent corrupt extraction
  (no `error()` set, unpack returns NULL).
- **Evidence:** `maybe_link()` → `find_link()` inserts the name into the
  hardlink hash *before* the caller creates anything
  (`init/initramfs.c:356-366`, `:390-395`, `:412-419`). If `filp_open`
  fails, `do_name` just returns 0 (`:396-397`) leaving the hash entry
  pointing at a never-created path. A later entry with the same
  ino/devmajor/devminor/nlink≥2 gets `init_link(old, new) < 0`, returns
  −1, and the REG path skips creation entirely (`if (ml >= 0)`,
  `:391`); device paths likewise require `maybe_link() == 0` (`:414`).
  No error is ever recorded.
- **Crafted bytes:** entry 1: REG, ino `11223344`, mode `000081a4`,
  nlink `00000002`, filesize 0, devmajor `00000001`, devminor `00000002`,
  namesize `00000013` (`"missing-dir/file\0"` = 18+1) → open fails ENOENT
  (parent absent), hash stores `missing-dir/file`.
  Entry 2: same ino/devmajor/devminor/nlink, name `"witness\0"`
  (namesize `00000008`), filesize `00000004`, data `"OKOK"`.
  Entry 0 (first) = guest `/init` that does `ls -l /witness`.
- **Trigger/signature:** actual: `/witness` missing, serial has no
  unpacking error, boot continues. Fixed: `/witness` exists with `OKOK`
  (fallback to regular creation after failed link) or unpack fails loudly.
- **Fix sketch:** split `find_link()` into lookup + insert; insert only
  after successful `filp_open`/`init_mknod`. On `init_link` failure,
  evict the stale hash entry and fall through to normal creation.
  KUnit: reuse `initramfs_test_hardlink` shape with a bogus first path.

## C4. `do_header` SkipIt transitions inherit stale `next_state` (first entry / across calls)

- **Mergeability: 3/5.** Benefit class: state-machine determinism;
  compressed-vs-uncompressed differential rejection.
- **Evidence:** `do_header` sets `state = SkipIt` (`init/initramfs.c:305`)
  for the oversize-name (`:306-307`), oversize-symlink (`:309-310`) and
  non-REG-with-body (`:317-319` fall-through) paths **without setting
  `next_state`**. `do_skip` then transitions to whatever `next_state`
  happens to be (`:329`): static-initial `Start` (0) for the very first
  entry, `Reset` after any normal entry (set in `do_name:373-374` /
  `do_symlink:459-460`), or leftovers from a previous `unpack_to_rootfs`
  call — the function resets `state/this_header/message` (`:539-541`)
  but not `next_state`, `collected`, or `my_inptr`, and frees `bufs`
  (`:580`) without clearing `collected`.
- **Crafted bytes (primary):** single entry, mode `000041ed` (DIR|0755),
  namesize `00001001` (4097 > PATH_MAX), filesize `00000024` (36) +
  36 data bytes + padding, no trailer; gzip-compress the whole payload.
  (This is exactly the shape `initramfs_test_fname_path_max` expects to
  be *skipped successfully* uncompressed.)
- **Trigger/signature:** actual: uncompressed → success (skip to `Start`);
  gzip → `Initramfs unpacking failed: junk at the end of compressed
  archive` (`:571-572`) because EOF state is `Start`, not `Reset`.
  Fixed: both succeed (entry skipped). Secondary KUnit trigger: call 1
  ends truncated in symlink `Collect` (`next_state=GotSymlink`,
  `collected`→freed `symlink_buf`); call 2's first entry is a
  DIR-with-body → `do_symlink` runs on stale `collected` (bogus symlink
  attempt / KASAN use-after-free if the allocation moved).
- **Fix sketch:** set `next_state = Reset` explicitly in `do_header`
  before every `SkipIt` return and initialise
  `next_state = Start; collected = NULL;` in `unpack_to_rootfs`.
  One-line-class hardening a maintainer can take independently of C1.

## C5. LZ4 wrapper reads the 4-byte magic before checking input length

- **Mergeability: 3/5.** Benefit class: OOB read (KASAN-detectable in
  unit test; masked in boot by page-rounded initrd).
- **Evidence:** `decompress_method()` only guarantees 2 magic bytes
  (`lib/decompress.c:68-72`). `unlz4` immediately does
  `chunksize = get_unaligned_le32(inp)` (`lib/decompress_unlz4.c:91`)
  with no `size >= 4` check — the `< 4` guard exists only for subsequent
  chunks (`:115-118`), where it also treats EOF as success via
  `exit_3` (`:198-199`, also `:131-134`). Other wrappers check their
  minimums first (gzip `len < 10`, lzo `HEADER_SIZE_MIN`).
- **Crafted bytes:** initrd = `02 21 4c` (3 bytes; first two bytes match
  the LZ4 magic `02 21` in `lib/decompress.c:58`), or a concatenated
  archive leaving a 2–3 byte LZ4 tail.
- **Trigger/signature:** KUnit/KASAN: call `unpack_to_rootfs()` on a
  kmalloc-exact 3-byte buffer → `KASAN: slab-out-of-bounds Read in
  unlz4/get_unaligned_le32`. In QEMU the byte past `phys_initrd_size`
  lies in the reserved page, so signature is only a tame
  "invalid header" error — state this honestly in the report to lklm.
- **Fix sketch:** in `unlz4`, `if (size < 4) { error("data corrupted");
  goto exit_2; }` before the first magic read (keep legacy
  EOF-terminated semantics for later chunks to avoid breaking
  preboot/callers).

## C6. Non-regular entries with bodies are silently not created (and dependents silently dropped)

- **Mergeability: 3/5.** Benefit class: silent corrupt extraction.
- **Evidence:** `do_header` only routes to `GotName` when
  `S_ISREG(mode) || !body_len` (`init/initramfs.c:317-318`). A DIR,
  FIFO, socket or device entry with `filesize > 0` stays in `SkipIt`,
  so the node is never created and its name is never nulterm-checked;
  a following `dir/file` entry then fails `filp_open` with ENOENT,
  which `do_name` swallows (`:395-397`) with no `error()`.
- **Crafted bytes:** entry 1 = `/init` script. Entry 2: mode `000041ed`
  (DIR|0755), name `"payload\0"` (namesize 8), filesize `00000004`,
  data `"XXXX"`. Entry 3: REG `"payload/witness\0"` (namesize 17),
  filesize 4, data `"OKOK"`.
- **Trigger/signature:** actual: `payload` and `payload/witness` both
  missing, no unpack error. Fixed: `payload` is a directory and
  `witness` contains `OKOK` (or unpack rejects the malformed DIR body
  loudly).
- **Fix sketch:** route all non-symlink types through `GotName`
  (drop the `!body_len` condition); `do_name` already sets
  `SkipIt/Reset` (`:373-374`) and `do_skip` jumps to `next_header`
  (`:303-304`), correctly skipping the body after creating the node.
  Alternatively `error("non-regular entry with body")`. Keep the
  `name_len > PATH_MAX` skip ahead of this dispatch (existing test).

## C7. Unknown file-type entries delete the existing file at that path

- **Mergeability: 2/5.** Benefit class: robustness (corrupt archive
  shouldn't remove previously extracted files); low security value
  since the same archive could just overwrite the path.
- **Evidence:** `do_name` calls `clean_path(collected, mode)`
  unconditionally (`init/initramfs.c:388`) before the type dispatch
  (`:389-420`). `clean_path` removes any existing node whose type
  differs from `fmode & S_IFMT` (`:347-353`). For an unknown type
  (mode type bits not in REG/DIR/LNK/BLK/CHR/FIFO/SOCK, with
  `body_len == 0` so it reaches `GotName` via `:317`), no creation
  branch runs — the net effect is pure deletion, with `error()` unset.
- **Crafted bytes:** entry 1 = `/init` (`ls -l /victim`). Entry 2: REG
  `"victim\0"` filesize 4 `"DATA"`. Entry 3: mode `00000000` (or
  `00003000`), same name `"victim\0"`, filesize 0, nlink 1.
- **Trigger/signature:** actual: `/victim` gone, no error. Fixed:
  `/victim` intact (unknown type rejected before `clean_path`, or
  unpack error). Note the same `clean_path(...,0)` call in
  `do_symlink` (`:455`) is intentional (replace-before-symlink) and
  not part of this finding.
- **Fix sketch:** validate `mode & S_IFMT` is a handled type in
  `do_header` (after the PATH_MAX skip), `error("unknown file type")`
  otherwise; or only call `clean_path` inside handled branches.

## C8. 32-bit-only `N_ALIGN(name_len)` wrap at namesize = 0xffffffff (desync to fake header)

- **Mergeability: 2/5.** Benefit class: 32-bit parser desync hardening.
- **Evidence:** `next_header` is computed **before** the
  `name_len > PATH_MAX` check (`init/initramfs.c:303-307`) and
  `N_ALIGN(len)` is `(((len)+1) & ~3) + 2` in `unsigned long`
  (`:77`, globals `:190-192`). On 32-bit, namesize `ffffffff` makes
  `len+1` wrap to 0, so `N_ALIGN` yields 2 instead of ~2^32; `do_skip`
  lands 2 bytes past the header and `Start` parses attacker-placed
  bytes inside the oversize name field as the next header. On 64-bit
  the `loff_t this_header` promotion makes the sum safe — verified, do
  not claim a 64-bit overflow.
- **Crafted bytes (i386 QEMU):** header mode `000081a4` (REG),
  **namesize `ffffffff`**, filesize `00000000`, then padding, then at
  file offset 112 a complete fake REG header creating `"pwned\0"`.
- **Trigger/signature:** actual (32-bit): `pwned` extracted. Fixed
  (u64 arithmetic / validate-first): entry skipped to true
  `next_header` or rejected as truncated, `pwned` absent.
- **Fix sketch:** compute `next_header` with `(u64)` casts /
  `check_add_overflow`, or perform the `name_len`/`body_len` sanity
  checks before computing it (saturating to `LOFF_MAX` preserves the
  oversize-skip semantics of `initramfs_test_fname_path_max`).

---

## Investigated and rejected (do not re-report)

- **Missing `TRAILER!!!` accepted** — intentional. `initramfs_test_data`,
  `initramfs_test_hardlink`, `initramfs_test_many` all expect NULL error
  without a trailer; code even frees hardlink state "without optional
  TRAILER!!!" (`init/initramfs.c:578`). C1 is about *incomplete entries*,
  not missing trailers.
- **Hex field parsing (`0x` injection, non-hex)** — already fixed with
  `hex2bin` (`init/initramfs.c:203-207`); covered by
  `initramfs_test_hdr_hex`.
- **Name/symlink NUL-termination overruns** — fixed and tested
  (`initramfs_test_fname_overrun`; checks at `:377-382`, `:448-453`).
- **PATH_MAX buffer equality** — `name_buf` is `N_ALIGN(PATH_MAX)`
  bytes (`:529`) for `name_len <= PATH_MAX`; `symlink_buf` is
  `PATH_MAX + N_ALIGN(PATH_MAX) + 1` (`:528`) and the worst index
  written, `N_ALIGN(4096)+4096 = 8194` (`:454`), is the last valid
  byte. No overflow.
- **`flush_buffer` always returning `origLen`** (`:505`) — every
  decompressor checks the flush return value, and `message` gates
  re-entry (`:490-491`). No silent-accept through this path found.
- **xz/zstd/lzo/bunzip2 `pos` on success** — all ≤ input length by
  construction (audited line-by-line); gzip (C2) is the exception.
- **64-bit `next_header` overflow** — fields are ≤ 32 bits each and
  `this_header` is `loff_t`; sum < 2^33. Only the 32-bit `N_ALIGN`
  macro wrap (C8) is real.
- **Hardlink hash name copy** — `strscpy` into a `kmalloc_flex`
  allocation sized by the already-nulterm-verified `name_len`
  (`:110-117`); safe. Allocation-failure `panic_show_mem` paths
  (`:112`, `:163`) are by-design boot behaviour, not a finding.

## Duplicate check

Local-tree dedup: the tree already contains the 2024-10/11 ddiss series
(nulterm checks, `hex2bin`, hardlink-leak-on-missing-trailer, PATH_MAX
skip) with KUnit coverage in `init/initramfs_test.c`; none of C1–C8
overlap those fixes/tests. Online check attempted 2026-12-11:
`websearch` failed (HTTP 402/429), lore.kernel.org and git.kernel.org
returned an Anubis bot wall, syzbot dashboard loaded but exposes no
initramfs subsystem view (endpoint 400) and no initramfs bug appeared
on the open-bugs first page. **Online dedup is therefore inconclusive**
— re-run a lore scan for `unpack_to_rootfs`, `my_inptr`, `N_ALIGN`,
`unlzo/unlz4 pos` before posting any of these.
