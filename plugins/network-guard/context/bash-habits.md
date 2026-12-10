Commands the user doesn't have to approve one by one (from the network-guard plugin):

- Change files with Edit/Write (`replace_all` for repeated text), not a python or sed script that rewrites them: a
  script is a Bash command the user must approve every time. To build a file from existing ones, Write the new text
  to scratchpad files and join them with `cat a b > out`, not a `{ printf …; cat …; }` group.
- Write Bash commands as literal text the permission allowlist can match: `&& echo ok || echo FAILED` to report an
  outcome, full paths instead of shell variables, globs (`0[23]-*.md`) or written-out names instead of `{a,b}` brace
  expansion, settings as arguments, paths relative to the session's directory, where every command already starts,
  and a file's lines read with Read or `head -n 30 a b` (sed counts as a write, and a glob in a write stops). `$?`,
  `$VAR`, `{a,b}`, `VAR=x cmd` prefixes, and a `cd` in a command that also has a second `cd`, a `git` or a redirect
  make the command stop for approval. So does every `for`/`while`/`until` loop: give all the files to one command
  (`tail -n +1 a b` prints each under a header, `grep -c x *.md` counts per file), and wait with a tool's own wait
  option rather than a polling loop.
