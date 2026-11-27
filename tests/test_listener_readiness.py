"""Startup health must include the node-specific HTTP listener sockets."""
from pathlib import Path
import unittest
from unittest import mock

from test_actions_probe_all import p


class ListenerReadinessTests(unittest.TestCase):
    """An available controller alone is insufficient evidence of probe readiness."""

    def test_startup_health_rejects_an_unbound_lane_port(self):
        """Return false if any required port refuses a connection despite the API."""
        runner = p.NativeProbe("unused")
        process = mock.Mock(poll=lambda: None)
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{}'
        with mock.patch.object(runner.opener, "open", return_value=response), \
             mock.patch.object(p.socket, "create_connection", side_effect=ConnectionRefusedError) as connect:
            self.assertFalse(runner.health(process, 20001, "synthetic", once=True, ports=[20002]))
        connect.assert_called_once_with(("127.0.0.1", 20002), timeout=0.1)

    def test_startup_health_checks_every_lane_and_closes_the_sockets(self):
        """Return true only after every supplied listener socket accepts TCP."""
        runner = p.NativeProbe("unused")
        process = mock.Mock(poll=lambda: None)
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{}'
        connection = mock.MagicMock()
        with mock.patch.object(runner.opener, "open", return_value=response), \
             mock.patch.object(p.socket, "create_connection", return_value=connection) as connect:
            self.assertTrue(runner.health(process, 20001, "synthetic", once=True, ports=[20002, 20003]))
        self.assertEqual(connect.call_count, 2)
        self.assertEqual(connection.__exit__.call_count, 2)

    def test_kernel_startup_supplies_all_lane_ports_to_its_readiness_gate(self):
        """Wait with the actual lane ports before a mocked successful curl trace."""
        runner = p.NativeProbe("unused")
        process = mock.Mock(poll=lambda: None)
        with mock.patch.object(p.subprocess, "Popen", return_value=process), \
             mock.patch.object(runner, "health", return_value=True) as health, \
             mock.patch.object(runner, "trace", return_value=("8.8.8.8", "US", "2", 20)):
            evidence, degraded, skipped = runner._run_kernel(
                Path("/unused"), [("first", 20002), ("second", 20003)], 20001, "synthetic")
        self.assertTrue(health.call_args_list[0].kwargs["once"])
        self.assertEqual(health.call_args_list[0].kwargs["ports"], [20002, 20003])
        self.assertIsInstance(health.call_args_list[0].kwargs["deadline"], float)
        self.assertEqual(len(evidence), 2)
        self.assertFalse(degraded)
        self.assertEqual(skipped, set())


    def test_startup_budget_covers_the_entire_listener_scan(self):
        """Stop a virtual 200-port scan when its shared absolute deadline expires."""
        runner = p.NativeProbe("unused")
        process = mock.Mock(poll=lambda: None)
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = b'{}'
        clock = [0.0]

        def connect(address, timeout):
            """Consume 90ms of simulated connection time; return a closed context."""
            clock[0] += 0.09
            return mock.MagicMock()

        with mock.patch.object(runner.opener, "open", return_value=response), \
             mock.patch.object(p.time, "monotonic", side_effect=lambda: clock[0]), \
             mock.patch.object(p.socket, "create_connection", side_effect=connect) as connections:
            self.assertFalse(runner.health(process, 20001, "synthetic", once=True,
                                           ports=list(range(21000, 21200)), deadline=15.0))
        self.assertLess(connections.call_count, 200)
        self.assertLessEqual(clock[0], 15.1)

    def test_an_expired_startup_budget_cannot_begin_measurement(self):
        """Reject readiness that arrives after the deadline before starting curl."""
        runner = p.NativeProbe("unused")
        process = mock.Mock(poll=lambda: None)
        with mock.patch.object(p.subprocess, "Popen", return_value=process), \
             mock.patch.object(p.time, "monotonic", side_effect=[0.0, 16.0]), \
             mock.patch.object(runner, "health", return_value=True), \
             mock.patch.object(runner, "trace") as trace:
            with self.assertRaisesRegex(p.ProbeError, "^kernel_start_failure$"):
                runner._run_kernel(Path("/unused"), [("first", 20002)], 20001, "synthetic")
        trace.assert_not_called()


if __name__ == "__main__":
    unittest.main()
