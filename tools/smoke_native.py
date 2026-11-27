#!/usr/bin/env python3
"""Opt-in real TLS smoke via a loopback HTTP hop; never publishes subscriptions."""
import argparse
import json
from pathlib import Path
import select
import socket
import socketserver
import sys
import threading
import time
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import actions_probe_all as probe


class TraceRelay(socketserver.StreamRequestHandler):
    """Relay only the fixed trace origin; TLS validation remains curl's job."""

    def handle(self):
        """Accept a fixed CONNECT target and forward its encrypted byte stream."""
        self.connection.settimeout(20)
        first = self.rfile.readline(8192).decode("ascii", "replace").split()
        if len(first) != 3 or first[:2] != ["CONNECT", "www.cloudflare.com:443"]:
            self.wfile.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        for _ in range(64):
            if self.rfile.readline(8192) in (b"\r\n", b"\n", b""):
                break
        with socket.create_connection(("www.cloudflare.com", 443), timeout=10) as upstream:
            self.wfile.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            self.wfile.flush()
            if self.server.handshake_delay:
                time.sleep(self.server.handshake_delay)
            sockets = [self.connection, upstream]
            while True:
                ready, _, _ = select.select(sockets, [], [], 20)
                if not ready:
                    return
                for source in ready:
                    data = source.recv(65536)
                    if not data:
                        return
                    destination = upstream if source is self.connection else self.connection
                    destination.sendall(data)


def main():
    """Verify merged aliases and own-egress rejection with the supplied kernel."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True)
    parser.add_argument("--handshake-delay", type=float, default=0,
                        help="Delay TLS relay by 0-10 seconds to exercise a full-budget retry")
    arguments = parser.parse_args()
    if not 0 <= arguments.handshake_delay <= 10:
        parser.error("--handshake-delay must be between 0 and 10 seconds")
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), TraceRelay)
    server.daemon_threads = True
    server.handshake_delay = arguments.handshake_delay
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        jobs = []
        for name in ("alpha", "beta"):
            config = {"proxies": [{"name": name, "type": "http", "server": "127.0.0.1", "port": server.server_address[1]}]}
            jobs.append(probe.SourceJob(name, config, probe.Graph(config), [name], set(), False))
        runner = probe.NativeProbe(arguments.kernel, workers=4, timeout=10, dedupe=True, ipv6=False)
        with mock.patch.object(runner, "trace", wraps=runner.trace) as traced:
            outcomes = runner.measure_jobs(jobs)
        assert [len(item[0]) for item in outcomes] == [1, 1], "native traces did not succeed"
        assert runner.dedup_saved == 1, "aliases were dialled independently"
        assert all(item[1:3] == (0, 0) for item in outcomes), "unexpected invalid/unverifiable roots"
        assert all(item[0][0].delay_ms > 0 for item in outcomes), "missing real curl timing"
        runner.baseline_ip = outcomes[0][0][0].ip
        rejected = runner.measure_jobs(jobs)
        assert not any(item[0] for item in rejected), "own-egress trace was accepted"
        assert runner.suppressed == 1, "shared own-egress leak was not rejected once"
        print(json.dumps({"status": "PASS", "sources": 2, "alive_aliases": 2,
                          "trace_attempts": traced.call_count, "saved_first_round": 1,
                          "own_egress_rejected": True, "live_tls_and_curl": True,
                          "handshake_delay_s": arguments.handshake_delay}))
        return 0
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


if __name__ == "__main__":
    raise SystemExit(main())
