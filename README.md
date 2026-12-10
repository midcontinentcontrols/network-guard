# network-guard

A Claude Code plugin for machines watched by endpoint security software. It makes Claude's network
requests look the way a careful developer would type them by hand:

- **Approved domains only.** Requests go only to hosts on the team list or your own list. Anything else is refused
  until you approve it.
- **Credentials stay off the command line.** A token expanded into curl's arguments (`-H "Authorization: Bearer
  $(cat token)"`) shows in the process list and in the security sensor's logs. Pass headers from a file
  (`curl -H @file`) instead.
- **TLS is verified.** Use `--cacert` and `--resolve` instead of `-k`. This also refuses `verify=False` and the like
  in inline Python or Node code, and `NODE_TLS_REJECT_UNAUTHORIZED=0` or `PYTHONHTTPSVERIFY=0` in the environment.
- **Upstream code is read, not downloaded with curl.** Use WebFetch for a single file, or a pinned shallow
  `git clone` for several.

It also tells Claude how to write Bash commands that fit your permission allowlist, so you aren't asked to approve
each one: Edit/Write rather than a sed or python script to change files, and literal commands rather than shell
variables, brace expansion and loops.

It has three parts:

| Part | What it does |
| --- | --- |
| `skills/network-requests` | Tells Claude how to shape requests. Shows up as `network-guard:network-requests`. |
| `hooks/check_network.py` | A PreToolUse hook on Bash. It refuses curl, wget, httpie, xh and `openssl s_client` commands that break the rules above. When it can't tell the host from the command (for example, the host is in a variable), it asks you instead. |
| `context/bash-habits.md` | The Bash command habits. A SessionStart hook adds them to every session, as a CLAUDE.md would. |

## Requirements

- Claude Code v2.1.295 or later (for `"onFailure": "block"`, below).
- Python 3.7 or later, and bash. `hooks/run_check.sh` runs the hook with the first working Python 3 among
  `python3`, `python` and `py`, so a python.org install works on Windows too, and the Microsoft Store's
  `python3` stub is skipped. On Windows the hook runs under Git Bash, the same shell as Claude's Bash tool.
- Without a Python 3, the hook fails and every Bash command is blocked, with a message saying why.

## Try it

Load it for one session without installing:

```bash
claude --plugin-dir /path/to/network-guard/plugins/network-guard
```

## Install

```bash
claude plugin marketplace add midcontinentcontrols/network-guard   # or /path/to/network-guard for a local checkout
claude plugin install network-guard@network-guard-marketplace
```

To remove it: `claude plugin uninstall network-guard@network-guard-marketplace`.

## Allowlists

There is one host per line, and `#` starts a comment. `*.example.com` matches any subdomain of example.com, but not
example.com itself.

- `plugins/network-guard/allowed-domains.txt` is the team's list. Change it by pull request.
- `~/.claude/allowed-domains.txt` is your own list. When Claude hits an unlisted host, it asks you, and adds the host
  only after you approve.

## Limits

The hook reads the command text before it runs. It catches literal URLs, inline credentials and `-k`. In inline
Python or Node code (`python -c`, `node -e`, `python3 - <<EOF`) that makes requests, it checks URL hosts against the
allowlists, refuses a credential written into the code, and refuses TLS turned off. Code with no literal URL in it,
such as a socket call, passes. It also checks the scripts a command hands to a shell (`bash -c '...'`, `eval`,
`bash <<EOF`), up to three shells deep. Other heredoc bodies, such as a commit message, are data and are not checked
as commands. It does not read script files: a `python3 fetch.py` that sets `verify=False`,
puts a token in a URL or calls an unlisted host gets through. This is an accepted limit. Nor does it check other
tools that reach the network, such as git, pip and npm. The skill covers these by instruction only. Treat the hook as a guardrail, not a sandbox.

If the hook itself fails (it can't start, finds no Python 3, exits non-zero or times out), the command is blocked
rather than run: `hooks.json` sets `"onFailure": "block"`, which needs Claude Code v2.1.295 or later.

## Rolling it out to everyone

Installing per person is opt-in, and anyone can turn it off. To make it mandatory, an admin sets these keys in
Claude Code's managed settings:

```json
{
  "extraKnownMarketplaces": {
    "network-guard-marketplace": { "source": { "source": "github", "repo": "midcontinentcontrols/network-guard" } }
  },
  "enabledPlugins": { "network-guard@network-guard-marketplace": true }
}
```

## Tests

```bash
python3 -m unittest discover -s plugins/network-guard/tests
claude plugin validate .
```
