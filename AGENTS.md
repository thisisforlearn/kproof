# kproof — agent/user preferences

- **"txt" means copy-paste plain text.** When the user asks for "the txt"
  (or similar), give the full plain-text email content in a code block
  (and keep the same text in `report/<thing>-email.txt`), NOT a
  `git send-email` command. Reason: the user does not have git
  send-email set up and sends manually via webmail; this is their
  standing choice — follow it without re-asking.
- Author identity: Vaibhav Agarwal <contectforbusiness@proton.me>
  (spelling verified deliverable — do not "correct" it).
- Work only inside `D:\bugs-in-linux`; never write to C: except
  preinstalled tool use. Keep the tree clean (delete scratch artifacts).
