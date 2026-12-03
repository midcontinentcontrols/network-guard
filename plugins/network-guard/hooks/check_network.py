#!/usr/bin/env python3
"""PreToolUse hook for Bash: network commands reach only approved domains, keep credentials off the
command line, and verify TLS.

Reads the hook JSON on stdin and prints a permission decision as JSON on stdout:
- deny: a credential on the command line, TLS verification off, or a host on no allowlist
- ask:  a network command whose host can't be read from the command text (a variable, a bare host)
- nothing (allow): every other command

Allowlists, one host per line, '#' comments, '*.example.com' for any subdomain:
- <plugin root>/allowed-domains.txt: the team's list
- ~/.claude/allowed-domains.txt: the user's own additions
Standard library only: it runs on every teammate's machine.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import sys
from pathlib import Path

NETWORK_TOOLS = {"curl", "wget", "http", "https", "httpie", "xh"}
PLUGIN_ROOT = Path(os.environ.get("CLAUDE_PLUGIN_ROOT", Path(__file__).resolve().parent.parent))
TEAM_LIST = PLUGIN_ROOT / "allowed-domains.txt"
USER_LIST = Path.home() / ".claude" / "allowed-domains.txt"

URL_HOST = re.compile(r"\b(?:https?|wss?|ftps?)://(?:[^@/\s'\"]*@)?(\[[^\]\s]+\]|[^/\s:'\"?#]+)", re.IGNORECASE)
OPENSSL_CONNECT = re.compile(r"-connect\s+['\"]?(\[[^\]\s]+\]|[^\s:'\"]+)")
CREDENTIAL_IN_ARGV = [
    (re.compile(r"(?:^|\s)(?:-H|--header)\s*=?\s*['\"]?(?:Authorization|Proxy-Authorization|Cookie|X-Api-Key)\s*:", re.IGNORECASE),
     "an auth header is on the command line"),
    (re.compile(r"(?:^|\s)(?:-u|--user|--proxy-user|--oauth2-bearer|--password|--http-password|--header=Authorization)"
                r"(?:\s+|=)['\"]?[^\s@'\"]", re.IGNORECASE),
     "a credential option carries its value on the command line"),
    (re.compile(r"[?&](?:access_token|token|api_key|apikey|key|password|secret)=", re.IGNORECASE),
     "a credential is in the URL"),
]
FIX_CREDENTIAL = (
    "Keep the credential in a mode-600 file and let the program read it: write the header line with the printf "
    "builtin (umask 077; printf 'Authorization: Bearer %s\\n' \"$(cat token)\" > auth.hdr) and pass it as "
    "curl -H @auth.hdr; basic auth goes in a file passed with curl -K or --netrc-file. See the network-requests skill."
)
SEGMENT_SPLIT = re.compile(r"\|\||&&|[;|&\n()`]|\$\(")
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
SHELL_KEYWORDS = {"do", "then", "else", "elif", "!", "{", "}", "if", "while", "until", "time"}
WRAPPERS = {"sudo", "env", "timeout", "nice", "nohup", "stdbuf", "command", "exec", "xargs", "builtin"}
WRAPPER_ARG = re.compile(r"\d+(?:\.\d+)?[smhd]?")


def load_list(path: Path) -> list[str]:
    try:
        lines = path.read_text().splitlines()
    except OSError:
        return []
    return [ln.split("#", 1)[0].strip().lower().rstrip(".") for ln in lines if ln.split("#", 1)[0].strip()]


def allowed(host: str, entries: list[str]) -> bool:
    host = host.lower().strip("[]").rstrip(".")
    for entry in entries:
        entry = entry.strip("[]")
        if entry.startswith("*."):
            if host.endswith(entry[1:]):
                return True
        elif host == entry:
            return True
    return False


def words(segment: str) -> list[str]:
    try:
        return shlex.split(segment, comments=False, posix=True)
    except ValueError:
        return segment.split()


def command_word(toks: list[str]) -> tuple[str, list[str]]:
    """The program a segment runs, past env assignments, shell keywords and wrappers like `timeout 10`."""
    i = 0
    while i < len(toks):
        tok = toks[i]
        if ASSIGNMENT.match(tok) or tok in SHELL_KEYWORDS:
            i += 1
        elif os.path.basename(tok) in WRAPPERS:
            i += 1
            while i < len(toks) and (toks[i].startswith("-") or WRAPPER_ARG.fullmatch(toks[i])):
                i += 1
        else:
            return os.path.basename(tok), toks[i + 1:]
    return "", []


def network_segments(command: str) -> list[tuple[str, str]]:
    """(tool, segment) for each pipeline/list segment that runs a network tool."""
    found = []
    for segment in SEGMENT_SPLIT.split(command):
        name, args = command_word(words(segment))
        if name in NETWORK_TOOLS or (name == "openssl" and "s_client" in args):
            found.append((name, segment))
    return found


def insecure_tls(tool: str, segment: str) -> bool:
    toks = words(segment)
    if tool == "curl":
        for t in toks:
            if t in ("--insecure", "--proxy-insecure"):
                return True
            if re.fullmatch(r"-[A-Za-z0-9#:]+", t) and not t.startswith("--") and "k" in t:
                return True
    if tool == "wget" and "--no-check-certificate" in toks:
        return True
    return tool in ("http", "https", "httpie", "xh") and any(t in ("--verify=no", "--verify=false") for t in toks)


def decide(command: str) -> tuple[str, str] | None:
    segments = network_segments(command)
    if not segments:
        return None

    for pattern, what in CREDENTIAL_IN_ARGV:
        if pattern.search(command):
            return "deny", f"network-guard: {what}, so it lands in the process list and endpoint security logs. {FIX_CREDENTIAL}"

    for tool, segment in segments:
        if insecure_tls(tool, segment):
            return "deny", (
                "network-guard: TLS verification is off. Verify the certificate instead: --cacert <root.crt> for a "
                "private CA, --resolve host:port:addr to pin an address. See the network-requests skill."
            )

    hosts = set(URL_HOST.findall(command)) | set(OPENSSL_CONNECT.findall(command))
    hosts = {h for h in hosts if h}
    unreadable = {h for h in hosts if "$" in h or "{" in h}
    hosts -= unreadable
    entries = load_list(TEAM_LIST) + load_list(USER_LIST)
    blocked = sorted(h for h in hosts if not allowed(h, entries))
    if blocked:
        return "deny", (
            f"network-guard: {', '.join(blocked)} is on no domain allowlist. Ask the user whether to allow it, one "
            f"domain at a time; when they approve, append it to {USER_LIST} (one host per line, *.example.com for "
            f"subdomains), then retry. For reading web pages or upstream source, prefer WebFetch."
        )
    if unreadable or not hosts:
        return "ask", "network-guard: can't read the destination host from this command; check where it connects."
    return None


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        if payload.get("tool_name") != "Bash":
            return 0
        result = decide(payload.get("tool_input", {}).get("command", ""))
    except Exception as exc:  # noqa: BLE001 - a broken check asks rather than silently allowing
        result = ("ask", f"network-guard: the check failed ({exc!r}); review this command by hand.")
    if result:
        decision, reason = result
        print(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": reason,
        }}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
