"""Tests for the network-guard hook. Run: python3 -m unittest discover -s plugins/network-guard/tests"""

import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HOOK = Path(__file__).resolve().parent.parent / "hooks" / "check_network.py"
spec = importlib.util.spec_from_file_location("check_network", HOOK)
cn = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cn)


class Decide(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.user_list = Path(self.tmp.name) / "allowed-domains.txt"
        self.user_list.write_text("# mine\n*.lab.example.com\n192.0.2.10\n")
        cn.USER_LIST = self.user_list

    def tearDown(self):
        self.tmp.cleanup()

    def decision(self, command):
        result = cn.decide(command)
        return result[0] if result else "allow"

    # Commands endpoint security flagged
    def test_source_download_to_tmp_from_unlisted_host(self):
        self.assertEqual(self.decision(
            "curl -fsSL https://raw.githubusercontent.com/caddyserver/caddy/v2.11.4/modules/caddypki/maintain.go "
            "-o /tmp/x/maintain.go"), "deny")

    def test_download_loop(self):
        self.assertEqual(self.decision(
            "D=/tmp/x; for f in ca.go caddyfile.go; do curl -fsSL "
            "https://raw.githubusercontent.com/caddyserver/caddy/v2.11.4/modules/caddypki/$f -o $D/$f; done"), "deny")

    def test_bearer_token_expanded_into_argv(self):
        result = cn.decide('S=/s; curl -s --cacert $S/r.crt -X POST -H "Authorization: Bearer $(cat $S/api.token)" '
                           "https://api.lab.example.com:8443/api/login")
        self.assertEqual(result[0], "deny")
        self.assertIn("auth header", result[1])

    def test_insecure_bundled_flag(self):
        result = cn.decide("curl -sk -o /dev/null https://app.lab.example.com:8443/")
        self.assertEqual(result[0], "deny")
        self.assertIn("TLS", result[1])

    def test_wildcard_dns_service_unlisted(self):
        self.assertEqual(self.decision("curl -s --cacert r.crt https://app.192-0-2-10.sslip.io:8443/"), "deny")

    # The shapes the skill recommends
    def test_header_file_and_cacert_to_listed_host(self):
        self.assertEqual(self.decision(
            "curl -sS --cacert /s/root.crt -H @/s/auth.hdr https://api.lab.example.com:8443/api/login"),
            "allow")

    def test_writing_the_header_file_is_not_a_network_command(self):
        self.assertEqual(self.decision(
            "umask 077; printf 'Authorization: Bearer %s\\n' \"$(cat /s/api.token)\" > /s/auth.hdr"), "allow")

    def test_openssl_listed_and_unlisted(self):
        self.assertEqual(self.decision(
            "echo | timeout 10 openssl s_client -connect 192.0.2.10:8443 -servername api.lab.example.com"),
            "allow")
        self.assertEqual(self.decision("openssl s_client -connect 10.0.0.9:443 </dev/null"), "deny")

    def test_team_list_localhost(self):
        self.assertEqual(self.decision("curl -s http://localhost:8000/health"), "allow")

    # Credentials and TLS, other forms
    def test_basic_auth_on_command_line(self):
        self.assertEqual(self.decision("curl -u admin:hunter2 http://localhost/"), "deny")

    def test_token_in_url(self):
        self.assertEqual(self.decision("curl 'http://localhost/api?access_token=abc'"), "deny")

    def test_wget_no_check_certificate(self):
        self.assertEqual(self.decision("wget --no-check-certificate https://localhost/x"), "deny")

    # TLS off outside the network tools
    def test_python_inline_verify_false(self):
        result = cn.decide("python3 -c \"import requests; requests.get('https://localhost:9/', verify=False)\"")
        self.assertEqual(result[0], "deny")
        self.assertIn("inline code", result[1])

    def test_python_heredoc_unverified_context(self):
        self.assertEqual(self.decision(
            "python3 - <<'EOF'\nimport ssl, urllib.request\n"
            "urllib.request.urlopen('https://localhost/', context=ssl._create_unverified_context())\nEOF"), "deny")

    def test_node_inline_reject_unauthorized(self):
        self.assertEqual(self.decision(
            "node -e \"require('https').get({host: 'localhost', rejectUnauthorized: false})\""), "deny")

    def test_node_env_prefix(self):
        result = cn.decide("NODE_TLS_REJECT_UNAUTHORIZED=0 node -e \"fetch('https://localhost:9/')\"")
        self.assertEqual(result[0], "deny")
        self.assertIn("environment variable", result[1])

    def test_env_wrapper_and_export(self):
        self.assertEqual(self.decision("env NODE_TLS_REJECT_UNAUTHORIZED=0 npm test"), "deny")
        self.assertEqual(self.decision("export PYTHONHTTPSVERIFY=0; python3 fetch.py"), "deny")

    def test_tls_strings_searched_not_set(self):
        self.assertEqual(self.decision('grep -rn "verify=False" src/'), "allow")
        self.assertEqual(self.decision("grep -rn NODE_TLS_REJECT_UNAUTHORIZED=0 ."), "allow")

    def test_python_verifying_with_ca_is_fine(self):
        self.assertEqual(self.decision(
            "python3 -c \"import requests; requests.get('https://localhost/', verify='/s/root.crt')\""), "allow")

    def test_script_file_is_not_read(self):
        # Known limit: the hook reads only the command text.
        self.assertEqual(self.decision("python3 /s/tls_off.py"), "allow")

    # Inline Python/Node code: hosts and credentials
    def test_python_c_unlisted_host(self):
        result = cn.decide("python3 -c \"import requests; requests.get('https://unlisted.example.net/')\"")
        self.assertEqual(result[0], "deny")
        self.assertIn("unlisted.example.net", result[1])

    def test_python_c_listed_host_is_fine(self):
        self.assertEqual(self.decision(
            "python3 -c \"import requests; print(requests.get('https://api.lab.example.com/', "
            "verify='/s/root.crt').status_code)\""), "allow")

    def test_bundled_c_flag_and_venv_python(self):
        self.assertEqual(self.decision(
            "uv run .venv/bin/python -Ic \"import urllib.request as u; u.urlopen('https://unlisted.example.net/')\""),
            "deny")

    def test_node_fetch_unlisted_host(self):
        self.assertEqual(self.decision("node -e \"fetch('https://unlisted.example.net/').then(r => r.text())\""),
                         "deny")

    def test_python_heredoc_unlisted_host(self):
        self.assertEqual(self.decision(
            "python3 - <<'EOF'\nimport requests\nrequests.get('https://unlisted.example.net/')\nEOF"), "deny")

    def test_python_literal_bearer(self):
        result = cn.decide("python3 -c \"import requests; requests.get('https://localhost/', "
                           "headers={'Authorization': 'Bearer abc123'})\"")
        self.assertEqual(result[0], "deny")
        self.assertIn("literal credential", result[1])

    def test_python_basic_auth_tuple(self):
        self.assertEqual(self.decision(
            "python3 -c \"import requests; requests.get('http://localhost/', auth=('admin', 'hunter2'))\""), "deny")

    def test_python_shell_expanded_token(self):
        result = cn.decide("python3 -c \"import requests; requests.get('https://localhost/', "
                           "headers={'Authorization': 'Bearer $(cat /s/api.token)'})\"")
        self.assertEqual(result[0], "deny")
        self.assertIn("expands", result[1])

    def test_python_token_in_url(self):
        self.assertEqual(self.decision(
            "python3 -c \"import requests; requests.get('https://localhost/api?access_token=abc')\""), "deny")

    def test_python_reading_the_token_file_is_fine(self):
        self.assertEqual(self.decision(
            "python3 -c \"import requests; requests.get('https://localhost/', "
            "headers={'Authorization': 'Bearer ' + open('/s/api.token').read().strip()})\""), "allow")

    def test_python_without_network_is_fine(self):
        self.assertEqual(self.decision(
            "python3 -c \"from urllib.parse import urlparse; print(urlparse('https://github.com/x').netloc)\""),
            "allow")
        self.assertEqual(self.decision("python3 -c \"import json; print(json.dumps({'url': 'https://github.com/'}))\""),
                         "allow")
        self.assertEqual(self.decision(
            "python3 -c \"from urllib import parse, request; request.urlopen('https://unlisted.example.net/')\""),
            "deny")

    def test_python_url_built_at_run_time_asks(self):
        self.assertEqual(self.decision("python3 -c \"import requests; requests.get(f'https://{h}/')\""), "ask")

    def test_python_network_code_without_url_is_fine(self):
        self.assertEqual(self.decision("python3 -c \"import socket; print(socket.gethostname())\""), "allow")

    def test_grep_and_python_in_one_command(self):
        # The code check reads only the code a command runs, not the whole command text.
        self.assertEqual(self.decision('grep -rn "verify=False" src/ && python3 -c "print(1)"'), "allow")

    def test_password_in_url(self):
        self.assertEqual(self.decision("curl https://admin:hunter2@localhost/"), "deny")

    # Scripts handed to a shell
    def test_bash_c_insecure(self):
        result = cn.decide("bash -c 'curl -k https://localhost/'")
        self.assertEqual(result[0], "deny")
        self.assertIn("TLS", result[1])

    def test_sh_c_unlisted_host(self):
        self.assertEqual(self.decision('sh -c "curl https://unlisted.example.net/"'), "deny")

    def test_bundled_c_flag_behind_wrapper(self):
        self.assertEqual(self.decision("timeout 10 bash -lc 'cd /s && curl -u admin:pw http://localhost/'"), "deny")

    def test_nested_shells(self):
        self.assertEqual(self.decision("""bash -c "sh -c 'curl -k https://localhost/'" """), "deny")

    def test_too_deep_asks(self):
        self.assertEqual(self.decision("""sh -c "sh -c \\"sh -c 'sh -c ls'\\"" """), "ask")

    def test_eval(self):
        self.assertEqual(self.decision("""eval "curl -k https://localhost/" """), "deny")

    def test_xargs_sh_c(self):
        self.assertEqual(self.decision("""printf '%s\\n' a b | xargs -I{} sh -c 'curl -k https://localhost/{}'"""),
                         "deny")

    def test_bash_c_clean_request_is_fine(self):
        self.assertEqual(self.decision("bash -c 'curl -sS --cacert /s/root.crt https://api.lab.example.com/'"),
                         "allow")

    def test_bash_c_without_network_is_fine(self):
        self.assertEqual(self.decision("bash -c 'cd /s && make test'"), "allow")

    def test_bash_running_a_script_file_is_not_read(self):
        self.assertEqual(self.decision("bash scripts/fetch.sh"), "allow")

    # Heredocs
    def test_heredoc_to_shell_is_a_script(self):
        self.assertEqual(self.decision("bash <<'EOF'\ncd /s\ncurl -k https://localhost/\nEOF"), "deny")

    def test_heredoc_data_is_not_a_command(self):
        # The commit message that tripped the env check: a body line starting with VAR=0.
        self.assertEqual(self.decision(
            "git commit -q -F - <<'EOF'\nfix: TLS checks\n\nNODE_TLS_REJECT_UNAUTHORIZED=0 and PYTHONHTTPSVERIFY=0 are "
            "refused.\ncurl -k is too.\nEOF\ngit log --oneline"), "allow")

    def test_python_heredoc_still_checked_for_tls(self):
        self.assertEqual(self.decision(
            "python3 - <<'EOF'\nimport requests\nrequests.get('https://localhost/', verify=False)\nEOF"), "deny")

    def test_herestring_is_not_a_heredoc(self):
        self.assertEqual(self.decision("grep -c x <<<abc; curl -k https://localhost/"), "deny")

    def test_netrc_file_is_fine(self):
        self.assertEqual(self.decision("curl --netrc-file /s/netrc https://localhost/"), "allow")

    # Hosts the check can't read
    def test_host_in_variable_asks(self):
        self.assertEqual(self.decision('curl -s --cacert r.crt "$U/auth"'), "ask")

    def test_bare_host_asks(self):
        self.assertEqual(self.decision("curl example.com"), "ask")

    # Not network commands
    def test_tool_name_as_argument(self):
        self.assertEqual(self.decision("grep -rn curl . | sort -k2"), "allow")

    def test_plain_command(self):
        self.assertEqual(self.decision("git status"), "allow")

    def test_wildcard_needs_a_subdomain(self):
        self.assertTrue(cn.allowed("api.lab.example.com", ["*.lab.example.com"]))
        self.assertFalse(cn.allowed("lab.example.com", ["*.lab.example.com"]))
        self.assertFalse(cn.allowed("evillab.example.com", ["*.lab.example.com"]))


class HookIO(unittest.TestCase):
    def run_hook(self, payload):
        out = subprocess.run([sys.executable, "-I", str(HOOK)], input=json.dumps(payload),
                             capture_output=True, text=True, check=True).stdout
        return json.loads(out) if out.strip() else None

    def test_deny_json(self):
        out = self.run_hook({"tool_name": "Bash", "tool_input": {"command": "curl -k https://localhost/"}})
        self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "PreToolUse")
        self.assertEqual(out["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_allow_prints_nothing(self):
        self.assertIsNone(self.run_hook({"tool_name": "Bash", "tool_input": {"command": "ls"}}))

    def test_bad_input_asks(self):
        out = subprocess.run([sys.executable, "-I", str(HOOK)], input="not json",
                             capture_output=True, text=True, check=True).stdout
        self.assertEqual(json.loads(out)["hookSpecificOutput"]["permissionDecision"], "ask")


class Launcher(unittest.TestCase):
    """run_check.sh, the command hooks.json runs: it finds a Python 3 on PATH and runs the hook with it."""
    LAUNCHER = HOOK.parent / "run_check.sh"

    def run_launcher(self, path):
        return subprocess.run([shutil.which("bash"), str(self.LAUNCHER)], env={"PATH": path},
                              input=json.dumps({"tool_name": "Bash", "tool_input": {"command": "curl -k https://localhost/"}}),
                              capture_output=True, text=True)

    def fake_python(self, bindir, name, script):
        exe = Path(bindir) / name
        exe.write_text("#!/bin/bash\n" + script)
        exe.chmod(0o755)

    def test_runs_the_hook(self):
        result = self.run_launcher(str(Path(sys.executable).parent) + ":/usr/bin:/bin")
        self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_skips_a_python3_that_is_not_python(self):
        # The Windows Store stub: on PATH as python3, fails when run. The launcher falls through to `python`.
        with tempfile.TemporaryDirectory() as bindir:
            self.fake_python(bindir, "python3", "exit 9009\n")
            self.fake_python(bindir, "python", f'exec "{sys.executable}" "$@"\n')
            result = self.run_launcher(bindir + ":/usr/bin:/bin")
        self.assertEqual(json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_no_python_fails(self):
        with tempfile.TemporaryDirectory() as bindir:
            self.fake_python(bindir, "python3", "exit 9009\n")
            result = self.run_launcher(bindir + ":/nonexistent")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no Python 3.7+ found", result.stderr)


if __name__ == "__main__":
    unittest.main()
