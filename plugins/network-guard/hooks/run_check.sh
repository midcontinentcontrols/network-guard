#!/usr/bin/env bash
# Runs check_network.py with the first Python 3.7+ on PATH: python3 on Linux and macOS; on Windows (Git Bash), python
# or the py launcher, since python3 there can be the Microsoft Store stub. Each candidate is tried before use, so a
# stub or a Python 2 is skipped. With none found it exits 1, and hooks.json's onFailure blocks the command.
hook="${CLAUDE_PLUGIN_ROOT:-${0%/*}/..}/hooks/check_network.py"
for py in python3 python py; do
  if command -v "$py" >/dev/null 2>&1 &&
    "$py" -c 'import sys; sys.exit(sys.version_info < (3, 7))' </dev/null >/dev/null 2>&1; then
    exec "$py" -I "$hook"
  fi
done
echo "network-guard: no Python 3.7+ found (tried python3, python, py); install Python 3 to run Bash commands" >&2
exit 1
