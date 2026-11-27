#!/usr/bin/env python3
"""Deterministic offline timings; fake network costs are not live-node claims."""
import importlib.util
import json
from pathlib import Path
import statistics
import sys
import tempfile
import time
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import actions_probe_all as probe


def make_jobs(count=12, unique=8):
    """Build count sources sharing unique connections; return prepared jobs."""
    jobs = []
    for index in range(count):
        nodes = [{"name": "s%d-n%d" % (index, offset), "type": "ss", "server": "192.0.2.%d" % (offset + 1),
                  "port": 443, "cipher": "aes-128-gcm", "password": "benchmark-only"} for offset in range(unique)]
        config = {"proxies": nodes}
        jobs.append(probe.SourceJob("source-%d" % index, config, probe.Graph(config),
                                    [item["name"] for item in nodes], set(), False))
    return jobs


def measure_dedup():
    """Run repeated-source workload; return elapsed time and actual dial count."""
    runner = probe.NativeProbe("unused", workers=8, dedupe=True, ipv6=True)
    process = mock.Mock()
    process.poll.return_value = None
    def trace(*args):
        """Simulate fixed I/O per dial; return consistent successful evidence."""
        time.sleep(0.008)
        return "8.8.8.8", "US", "2", 8
    started = time.perf_counter()
    with mock.patch.object(runner, "validate", return_value=True), \
         mock.patch.object(runner, "health", return_value=True), \
         mock.patch.object(runner, "trace", side_effect=trace) as traced, \
         mock.patch.object(probe.subprocess, "Popen", return_value=process):
        outcomes = runner.measure_jobs(make_jobs())
    assert sum(len(outcome[0]) for outcome in outcomes) == 96
    return {"seconds": time.perf_counter() - started, "dials": traced.call_count,
            "saved": runner.dedup_saved}


def measure_retry():
    """Time one slow lane plus one retried lane; return elapsed seconds."""
    runner = probe.NativeProbe("unused", workers=2, timeout=15, ipv6=True)
    process = mock.Mock()
    process.poll.return_value = None
    def trace(port, directory, timeout=None):
        """Simulate the same timeout budgets for both scheduler versions."""
        if port == 2 and timeout is not None:
            return None
        time.sleep(0.12)
        return "8.8.8.8", "US", "2", 120
    started = time.perf_counter()
    with mock.patch.object(runner, "health", return_value=True), \
         mock.patch.object(runner, "trace", side_effect=trace), \
         mock.patch.object(probe.subprocess, "Popen", return_value=process):
        runner._run_kernel(Path("/unused"), [("slow", 1), ("retry", 2)], 3, "test")
    return time.perf_counter() - started


def measure_graph():
    """Time repeated dependency traversals; return seconds for 2000 closures."""
    nodes = [{"name": "root-%d" % index, "type": "ss", "server": "192.0.2.1", "port": 443,
              "password": "benchmark-only", **({"dialer-proxy": "root-%d" % (index - 1)} if index else {})}
             for index in range(30)]
    graph = probe.Graph({"proxies": nodes})
    graph.identity("root-29")
    started = time.perf_counter()
    for _ in range(2000):
        graph.closure(["root-29"])
        graph.dial_servers("root-29")
    return time.perf_counter() - started


def main():
    """Run three samples per scenario; print JSON benchmark evidence."""
    duplicates = [measure_dedup() for _ in range(3)]
    print(json.dumps({"kind": "controlled-offline", "samples": 3,
        "cross_source": {"median_s": round(statistics.median(item["seconds"] for item in duplicates), 6),
                         "dials": duplicates[-1]["dials"], "saved": duplicates[-1]["saved"]},
        "retry_median_s": round(statistics.median(measure_retry() for _ in range(3)), 6),
        "graph_median_s": round(statistics.median(measure_graph() for _ in range(3)), 6)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
