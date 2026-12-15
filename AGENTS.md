# kproof — agent/user preferences

- **"txt" means copy-paste plain text.** When the user asks for "the txt"
  (or similar), give the full plain-text email content in a code block
  (and keep the same text in `report/<thing>-email.txt`), NOT a
  `git send-email` command. Reason: the user does not have git
  send-email set up and sends manually via webmail; this is their
  standing choice — follow it without re-asking.
- **Sending patches: use `email-git`, never bare `git send-email`.**
  The user's PowerShell function `email-git` (in their profile) starts
  Hydroxide SMTP (`D:\mekg\hydroxide-new\hydroxide.exe smtp`) in the
  background, runs `git send-email --reply-to="Vaibhav Agarwal
  <contectforbusiness@proton.me>" <recipients...> <patch>`, then stops
  Hydroxide. Usage: `email-git <patch-file> --to="<maintainer>" --cc="<list>"`.
  Always include `--cc="contectforbusiness@proton.me"` (main address)
  so replies also land there; Reply-To is set by the function.
  Run `./scripts/checkpatch.pl --strict` (from the kernel tree) before
  sending. Supersedes the webmail-only note above when the user asks
  to actually send.
- Author identity: Vaibhav Agarwal <contectforbusiness@proton.me>
  (spelling verified deliverable — do not "correct" it).
- Work only inside `D:\bugs-in-linux`; never write to C: except
  preinstalled tool use. Keep the tree clean (delete scratch artifacts).
