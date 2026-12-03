"""Tests for the network-guard hook. Run: python3 -m unittest discover -s plugins/network-guard/tests"""

import importlib.util
import json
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


if __name__ == "__main__":
    unittest.main()
