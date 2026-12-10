---
name: network-requests
description: Shell network requests (curl, wget, python requests, openssl s_client). Use before fetching web pages or upstream source files, or calling an API with a token.
---

# Network requests

Every command we run lands, command line and all, in the endpoint security sensor's telemetry, and
in the user's approval prompt. Shape each request the way a careful developer would type it by hand: the request
is plain to read, credentials stay in files, and TLS is verified.

## Domains

Approved hosts are in two allowlists: the team's `allowed-domains.txt` in this plugin, and the user's own
`~/.claude/allowed-domains.txt` (one host per line, `*.example.com` for any subdomain). Ask the user before the first
request to a host on neither, one host at a time; when they approve, append it to their own list. The plugin's hook
refuses network commands to unlisted hosts, and asks the user when it can't read the host from the command.

## Reading upstream code and docs

- One page or one file: **WebFetch** (or the web-fetch agent). Nothing runs on the host.
- Several files of one project: a pinned checkout in the scratchpad, `git clone --depth 1 --branch <tag> <repo>
  <scratchpad>/<name>`, or the language's own cache (`go mod download <module>@<version>`, `pip download --no-deps
  <pkg>==<version>`). Read and grep there.
- Downloaded files are data: read them, run nothing from them.

## Credentials

A credential lives in a mode-600 file in the scratchpad and is read by the program, never written into a command
line. `$(cat token)` expands before the program starts, so the token sits in its argv: visible to `ps`, logged by the
sensor, and kept in the security vendor's cloud.

- curl header: write the whole header line to a file once, then pass the file:
  ```bash
  umask 077; printf 'Authorization: Bearer %s\n' "$(cat "$S/api.token")" > "$S/auth.hdr"
  curl -sS --cacert "$S/root.crt" -H @"$S/auth.hdr" https://api.example.home.arpa:8443/...
  ```
  (`printf` is a shell builtin, so the token never reaches an argv.) Basic auth and other options go in a config file
  passed with `curl -K <file>` or `--netrc-file <file>`.
- Credentials stay out of URLs (`?token=...`) for the same reason.
- Python: the script opens the token file itself.

## TLS

Verify every certificate: `--cacert <root>` for a private CA (e.g. Caddy's local root), `--resolve host:port:addr` to
pin the address of a name that does not resolve yet. Use the deployment's real names (`*.home.arpa`, the org's DNS)
over wildcard-DNS services (sslip.io, nip.io), whose answers come from an outside server.

## Readable commands

A multi-line Python step, or any parsing longer than a one-liner, goes in a script file in the scratchpad, run as
`python3 <file>`, so the user and a security reviewer can read what ran.
