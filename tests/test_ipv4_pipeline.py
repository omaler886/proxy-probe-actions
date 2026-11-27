"""Offline integration of explicit entry mapping, curl family, and exit output."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_actions_probe_all import node, p


class IPv4PipelineTests(unittest.TestCase):
    """Mapped entries must be dialled locally without using a helper session."""

    def test_explicit_mapping_reaches_probe_and_private_exit_output(self):
        original = {"proxies": [node("mapped", server="2001:db8::1", sni="tls.example.invalid")]}
        observed = []

        def transport(method, url, headers=None, body=None):
            """Serve one synthetic source, with no real credentials or network."""
            if url.endswith("/api/subs"):
                return b'{"data":[{"name":"airport"}]}', {}
            return p.canonical(original).encode(), {}

        class Probe:
            ipv6 = False
            def __call__(self, graph, roots):
                """Capture mapped endpoint fields and return fresh trace evidence."""
                observed.append(graph.nodes[roots[0]])
                return [p.Measurement(roots[0], "8.8.8.8", "US", "2", 120)], 0, 0

        with tempfile.TemporaryDirectory() as temporary:
            with mock.patch.object(p.subprocess, "run", side_effect=AssertionError("unexpected external process")):
                code, summary = p.run({"SUBSTORE_BASE": "https://fixture.invalid/private",
                                       "PROBE_OUTPUT_DIR": temporary,
                                       "PROBE_FRONT_SUB": "",
                                       "PROBE_IPV4_MAP_JSON": '{"[2001:db8::1]:443":"192.0.2.8"}',
                                       "PROBE_V6_HELPER": "unused.invalid",
                                       "PROBE_V6_SSH_PORT": "22"}, transport, Probe())
            self.assertEqual(code, 0)
            self.assertEqual(summary["entry_mapping"], {"mapped": 1, "unmapped": 0})
            exits_path = Path(temporary) / "exit-ips.json"
            self.assertEqual(json.loads(exits_path.read_text())["airport"][0]["ip"], "8.8.8.8")
            self.assertEqual(exits_path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(observed[0]["server"], "192.0.2.8")
        self.assertEqual(observed[0]["ip-version"], "ipv4")
        self.assertEqual(observed[0]["port"], 443)
        self.assertEqual(observed[0]["sni"], "tls.example.invalid")
        self.assertEqual(original["proxies"][0]["server"], "2001:db8::1")

    def test_existing_operator_metadata_maps_only_its_source(self):
        config = {"proxies": [node("entry", server="2001:db8::1")]}
        source = {"name": "airport", "process": [{"type": "Script Operator", "args": {
            "content": 'const rules = {"2001:db8::1": "192.0.2.8"};'}}]}

        def transport(method, url, headers=None, body=None):
            """Return source-scoped mapping metadata and an unmapped config."""
            return (json.dumps({"data": [source]}).encode() if url.endswith("/api/subs")
                    else p.canonical(config).encode()), {}

        store = p.SubStore("https://fixture.invalid/private", transport)
        self.assertEqual(store.sources(), ["airport"])
        self.assertEqual(store.config("airport")["proxies"][0]["server"], "192.0.2.8")

    def test_bad_mapping_fails_before_any_network_or_value_leak(self):
        transport = mock.Mock()
        with tempfile.TemporaryDirectory() as temporary:
            code, summary = p.run({"SUBSTORE_BASE": "https://fixture.invalid/private",
                                   "PROBE_OUTPUT_DIR": temporary,
                                   "PROBE_IPV4_MAP_JSON": "private-invalid-json-value"}, transport, mock.Mock())
        self.assertEqual(code, 2)
        self.assertEqual(summary["error_code"], "ipv4_map_invalid")
        self.assertNotIn("private-invalid", json.dumps(summary))
        transport.assert_not_called()

    def test_unmapped_bracketed_ipv6_never_dials_or_counts_dead(self):
        """Classify bracketed roots and dialers as unverified without any dialing."""
        for address in ("[2001:db8::1]", "[2001:db8::1]:443"):
            with self.subTest(address=address):
                config = {"proxies": [node("entry", server=address)]}
                graph = p.Graph(config)
                runner = p.NativeProbe("unused", ipv6=False, dedupe=True)
                with mock.patch.object(runner, "validate") as validate, \
                     mock.patch.object(runner, "trace") as trace:
                    self.assertEqual(runner(graph, ["entry"]), ([], 0, 1))
                validate.assert_not_called()
                trace.assert_not_called()
                chained = {"proxies": [node("root", **{"dialer-proxy": "entry"}),
                                        node("entry", server=address)]}
                jobs = [p.SourceJob(name, chained, p.Graph(chained), ["root"], set(), False)
                        for name in ("first", "second")]
                with mock.patch.object(runner, "validate") as validate, \
                     mock.patch.object(runner, "trace") as trace:
                    outcomes = runner.measure_jobs(jobs)
                self.assertTrue(all(outcome[:3] == ([], 0, 1) for outcome in outcomes))
                validate.assert_not_called()
                trace.assert_not_called()

    def test_kernel_and_every_dependency_force_ipv4(self):
        document = {"proxies": [node("root", **{"ip-version": "ipv6"}), node("front")]}
        config = p.kernel_config_document(document, ["root"], [20001], 20002, "test")
        self.assertFalse(config["ipv6"])
        self.assertTrue(all(item["ip-version"] == "ipv4" for item in config["proxies"]))
        self.assertEqual(document["proxies"][0]["ip-version"], "ipv6")
        self.assertFalse(p.NativeProbe("unused", ipv6=True).ipv6)

    def test_malformed_outcome_does_not_abort_other_sources(self):
        configs = {name: {"proxies": [node(name)]} for name in ("bad", "good")}
        class Probe:
            ipv6 = False
            def measure_jobs(self, jobs, batch=0):
                """Return one malformed result and one usable source measurement."""
                return [object(), ([p.Measurement("good", "8.8.8.8", "US")], 0, 0)]
        outcomes = p.measure_all(list(configs), configs, None, Probe())
        self.assertTrue(outcomes[0].failed)
        self.assertFalse(outcomes[1].failed)
        self.assertEqual(outcomes[1].alive, 1)


if __name__ == "__main__":
    unittest.main()
