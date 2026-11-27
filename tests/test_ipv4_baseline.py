"""IPv4 direct-egress baselines and sanitized mapping conflict diagnostics."""
import json
import tempfile
import unittest
from unittest import mock

from test_actions_probe_all import node, p


GOOD = b"ip=8.8.8.8\nloc=US\nvisit_scheme=https\ntls=TLSv1.3\n"


class IPv4BaselineTests(unittest.TestCase):
    """The direct reference and measured curl must use the same address family."""

    def test_native_baseline_is_direct_ipv4_curl(self):
        """Return verified IPv4 only from an explicitly proxy-free curl request."""
        with mock.patch.object(p.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=GOOD)) as run:
            self.assertEqual(p.runner_exit_ip(), "8.8.8.8")
        command = run.call_args.args[0]
        self.assertIn("--ipv4", command)
        self.assertEqual(command[command.index("--proxy") + 1], "")
        self.assertEqual(command[command.index("--noproxy") + 1], "*")
        self.assertNotIn("--insecure", command)
        self.assertEqual(command[-1], p.TRACE_URL)

    def test_an_ipv6_baseline_is_rejected(self):
        """Never compare an IPv4 trace against a runner's IPv6-only reference."""
        ipv6 = GOOD.replace(b"8.8.8.8", b"2606:4700:4700::1111")
        self.assertIsNone(p.runner_exit_ip(lambda *arguments: (ipv6, {})))

    def test_failed_native_baseline_aborts_before_dialing(self):
        """Return a fixed failure code rather than silently disabling leak checks."""
        runner = p.NativeProbe("unused")

        def transport(method, url, headers=None, body=None):
            """Serve a synthetic source list or config without contacting the net."""
            return (b'{"data":[{"name":"fixture"}]}' if url.endswith("/api/subs")
                    else p.canonical({"proxies": [node("entry")]}).encode()), {}

        with tempfile.TemporaryDirectory() as temporary, \
             mock.patch.object(p, "runner_exit_ip", return_value=None) as baseline, \
             mock.patch.object(runner, "measure_jobs") as measure:
            code, summary = p.run({"SUBSTORE_BASE": "https://fixture.invalid/private",
                                   "PROBE_OUTPUT_DIR": temporary, "PROBE_FRONT_SUB": ""},
                                  transport, runner)
        self.assertEqual(code, 2)
        self.assertEqual(summary["error_code"], "runner_baseline_failure")
        baseline.assert_called_once_with()
        measure.assert_not_called()

    def test_conflicts_are_visible_as_a_sanitized_aggregate(self):
        """Continue with excluded ambiguous maps but report their exact count."""
        content = 'const rules={"2001:db8::1":"192.0.2.1","2001:db8::1":"192.0.2.2"};'
        metadata = {"name": "fixture", "process": [{"type": "Script Operator", "args": {"content": content}}]}

        def transport(method, url, headers=None, body=None):
            """Serve conflicting mapping metadata with a separate healthy IPv4 node."""
            return (json.dumps({"data": [metadata]}).encode() if url.endswith("/api/subs")
                    else p.canonical({"proxies": [node("entry")]}).encode()), {}

        def measure(graph, roots):
            """Return a deterministic successful trace for the healthy test node."""
            return [p.Measurement("entry", "8.8.8.8", "US")], 0, 0

        with tempfile.TemporaryDirectory() as temporary:
            code, summary = p.run({"SUBSTORE_BASE": "https://fixture.invalid/private",
                                   "PROBE_OUTPUT_DIR": temporary, "PROBE_FRONT_SUB": ""},
                                  transport, measure)
        self.assertEqual(code, 0)
        self.assertEqual(summary["mapping_conflicts"], 1)
        self.assertNotIn("192.0.2.1", json.dumps(summary))


if __name__ == "__main__":
    unittest.main()
