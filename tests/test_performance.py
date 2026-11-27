"""Offline concurrency and cache contracts; no external services required."""
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from test_actions_probe_all import node, p


class RoundCacheTests(unittest.TestCase):
    """Connection reuse must retain per-source evidence and dependency identity."""

    def make_job(self, name, server="1.1.1.1", **fields):
        """Build a source job from its name/server/fields; return its graph."""
        config = {"proxies": [node(name, server=server, **fields)]}
        return p.SourceJob(name, config, p.Graph(config), [name], set(), False)

    def run_jobs(self, jobs, **options):
        """Measure supplied jobs with a fake kernel; return outcomes/probe/dials."""
        probe = p.NativeProbe("mihomo", dedupe=True, ipv6=True, **options)
        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch.object(probe, "validate", return_value=True), \
             mock.patch.object(probe, "health", return_value=True), \
             mock.patch.object(probe, "trace", return_value=("8.8.8.8", "US", "2", 20)) as trace, \
             mock.patch.object(p.subprocess, "Popen", return_value=process):
            outcomes = probe.measure_jobs(jobs)
        return outcomes, probe, trace.call_count

    def test_identical_connections_across_sources_share_one_dial(self):
        jobs = [self.make_job("alpha"), self.make_job("beta")]
        outcomes, probe, dials = self.run_jobs(jobs)
        self.assertEqual(dials, 1)
        self.assertEqual(probe.dedup_saved, 1)
        self.assertEqual([[item.name for item in value[0]] for value in outcomes], [["alpha"], ["beta"]])
        self.assertEqual([value[1:] for value in outcomes], [(0, 0, 0), (0, 0, 0)])

    def test_round_evidence_is_never_reused_by_the_next_call(self):
        jobs = [self.make_job("alpha"), self.make_job("beta")]
        outcomes, probe, dials = self.run_jobs(jobs)
        with mock.patch.object(probe, "validate", return_value=True), \
             mock.patch.object(probe, "health", return_value=True), \
             mock.patch.object(probe, "trace", return_value=None) as trace, \
             mock.patch.object(p.subprocess, "Popen", return_value=mock.Mock(poll=lambda: None)):
            second = probe.measure_jobs(jobs)
        self.assertEqual(dials, 1)
        self.assertEqual(trace.call_count, 2)
        self.assertTrue(all(not value[0] for value in second))

    def test_different_dialers_never_share_measurement(self):
        jobs = []
        for name, front_server in (("alpha", "2.2.2.2"), ("beta", "3.3.3.3")):
            config = {"proxies": [node(name, server="1.1.1.1", **{"dialer-proxy": "front"}),
                                    node("front", server=front_server)]}
            jobs.append(p.SourceJob(name, config, p.Graph(config), [name], set(), False))
        self.assertEqual(self.run_jobs(jobs)[2], 2)

    def test_shared_rejection_is_attributed_to_every_source(self):
        jobs = [self.make_job("alpha"), self.make_job("beta")]
        probe = p.NativeProbe("mihomo", dedupe=True, ipv6=True)
        with mock.patch.object(probe, "validate", return_value=False), \
             mock.patch.object(p.subprocess, "Popen") as start:
            outcomes = probe.measure_jobs(jobs)
        self.assertEqual([value[1] for value in outcomes], [1, 1])
        start.assert_not_called()

    def test_shared_dead_kernel_makes_each_alias_unverifiable(self):
        jobs = [self.make_job("alpha"), self.make_job("beta")]
        probe = p.NativeProbe("mihomo", dedupe=True, ipv6=True)
        with mock.patch.object(probe, "validate", return_value=True), \
             mock.patch.object(probe, "_run_kernel", return_value=([(None, 0)], True, set())):
            outcomes = probe.measure_jobs(jobs)
        self.assertEqual([value[2] for value in outcomes], [1, 1])

    def test_shared_prefilter_is_counted_for_each_alias(self):
        jobs = [self.make_job("alpha"), self.make_job("beta")]
        probe = p.NativeProbe("mihomo", dedupe=True, ipv6=True)
        with mock.patch.object(probe, "validate", return_value=True), \
             mock.patch.object(probe, "_run_kernel", return_value=([(None, 0)], False, {0})):
            outcomes = probe.measure_jobs(jobs)
        self.assertEqual([value[3] for value in outcomes], [1, 1])

    def test_empty_merged_jobs_start_no_kernel(self):
        config = {"proxies": []}
        jobs = [p.SourceJob(name, config, p.Graph(config), [], set(), False) for name in ("a", "b")]
        probe = p.NativeProbe("mihomo", dedupe=True, ipv6=True)
        with mock.patch.object(probe, "validate") as validate, mock.patch.object(p.subprocess, "Popen") as start:
            self.assertEqual(probe.measure_jobs(jobs), [([], 0, 0, 0), ([], 0, 0, 0)])
        validate.assert_not_called()
        start.assert_not_called()

    def test_graph_cache_returns_independent_collections(self):
        graph = p.Graph({"proxies": [node("root", **{"dialer-proxy": "front"}), node("front")]})
        first = graph.closure(["root"])
        first[0].clear()
        servers = graph.dial_servers("root")
        servers.clear()
        self.assertEqual(graph.closure(["root"])[0], {"root", "front"})
        self.assertEqual(len(graph.dial_servers("root")), 2)


class ThreadSchedulingTests(unittest.TestCase):
    """A slow first pass must not hold back another lane's full retry."""

    def test_retry_starts_before_other_first_pass_finishes(self):
        probe = p.NativeProbe("mihomo", workers=2, timeout=15, ipv6=True)
        retry_started = threading.Event()
        observed = []

        def trace(port, directory, timeout=None):
            """Coordinate two loopback lanes; return synthetic trace evidence."""
            if port == 1:
                observed.append(retry_started.wait(0.5))
                return "8.8.8.8", "US", "2", 20
            if timeout is not None:
                return None
            retry_started.set()
            return "8.8.4.4", "US", "2", 20

        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch.object(probe, "trace", side_effect=trace), \
             mock.patch.object(probe, "health", return_value=True), \
             mock.patch.object(p.subprocess, "Popen", return_value=process):
            evidence, degraded, skipped = probe._run_kernel(Path("/unused"), [("slow", 1), ("retry", 2)], 3, "test")
        self.assertEqual(observed, [True])
        self.assertFalse(degraded)
        self.assertFalse(skipped)
        self.assertTrue(all(item[0] for item in evidence))

    def test_direct_leak_is_never_retried(self):
        probe = p.NativeProbe("mihomo", ipv6=True)
        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch.object(probe, "trace", return_value=p.DIRECT_LEAK) as trace, \
             mock.patch.object(probe, "health", return_value=True), \
             mock.patch.object(p.subprocess, "Popen", return_value=process):
            probe._run_kernel(Path("/unused"), [("root", 1)], 2, "test")
        self.assertEqual(trace.call_count, 1)


class BatchGeolocationTests(unittest.TestCase):
    """Batch all round exits before per-source formatting performs lookups."""

    def test_sources_share_one_initial_prefetch_batch(self):
        configs = {name: {"proxies": [node(name)]} for name in ("alpha", "beta")}
        class Probe:
            ipv6 = True
            def measure_jobs(self, jobs, batch=0):
                """Return distinct synthetic egress addresses for supplied jobs."""
                return [([p.Measurement(job.name, "8.8.8.%d" % (index + 1), "US")], 0, 0)
                        for index, job in enumerate(jobs)]
        calls = []
        with mock.patch.object(p.geo_naming, "prefetch", side_effect=lambda items: calls.append(list(items))):
            results = p.measure_all(list(configs), configs, None, Probe())
        self.assertTrue(all(not result.failed for result in results))
        self.assertEqual(set(calls[0]), {("8.8.8.1", "US"), ("8.8.8.2", "US")})


if __name__ == "__main__":
    unittest.main()
