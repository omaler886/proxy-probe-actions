"""A full retry must not silently retain a shorter TLS connect timeout."""
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from test_actions_probe_all import p


class TraceConnectBudgetTests(unittest.TestCase):
    """TLS negotiation is part of curl's connect phase, including proxy traces."""

    def test_each_attempt_preserves_its_entire_connection_budget(self):
        """Give fast and full attempts their actual budget without changing max-time."""
        for configured, attempt, expected in ((15, None, 15), (15, 5, 5), (1, 3, 1), (120, None, 120)):
            with self.subTest(configured=configured, attempt=attempt), \
                 tempfile.TemporaryDirectory() as temporary, \
                 mock.patch.object(p.subprocess, "run", return_value=mock.Mock(returncode=28)) as run:
                runner = p.NativeProbe("unused", timeout=configured)
                self.assertIsNone(runner.trace(20001, Path(temporary), timeout=attempt))
            command = run.call_args.args[0]
            self.assertEqual(command[command.index("--connect-timeout") + 1], str(expected))
            self.assertEqual(command[command.index("--max-time") + 1], str(expected))
            self.assertEqual(run.call_args.kwargs["timeout"], expected + 3)


if __name__ == "__main__":
    unittest.main()
