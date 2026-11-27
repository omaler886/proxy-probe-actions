"""Exercise actual workflow cache shell scripts without public network calls."""
import gzip
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
PIN = "60de76a35a6cbf7b4fa4a20f5c257c24345d1d635ab1aa3877022a1997ef413c"


class WorkflowCacheTests(unittest.TestCase):
    """Cold/warm/corrupt states must preserve verified dependency installation."""

    def setUp(self):
        """Create isolated input archives and a fake curl executable."""
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.bin = self.root / "fake-bin"
        self.bin.mkdir()
        self.environment = dict(os.environ, RUNNER_TEMP=str(self.root), GITHUB_ENV=str(self.root / "env"),
                                GITHUB_OUTPUT=str(self.root / "output"),
                                PATH=str(self.bin) + os.pathsep + os.environ["PATH"])
        self.fixture = self.root / "fixture.gz"
        self.fixture.write_bytes(gzip.compress(b"#!/bin/bash\nprintf 'fixture kernel\\n'\n"))
        self.environment["FIXTURE"] = str(self.fixture)
        self.environment["DOWNLOAD_LOG"] = str(self.root / "downloads")
        curl = self.bin / "curl"
        curl.write_text("""#!/bin/bash
set -euo pipefail
printf 'download\n' >> "$DOWNLOAD_LOG"
destination=
url=
while (($#)); do
  if [[ "$1" == -o ]]; then destination="$2"; shift 2; continue; fi
  if [[ "$1" == https:* ]]; then url="$1"; fi
  shift
done
if [[ "${FAIL_CURRENT:-0}" == 1 && "$url" == *2026-11* ]]; then
  printf 'partial' > "$destination"
  exit 22
fi
cp "$FIXTURE" "$destination"
""", encoding="utf-8")
        curl.chmod(0o700)
        workflow = yaml.safe_load((ROOT / ".github/workflows/probe-all.yml").read_text(encoding="utf-8"))
        self.steps = workflow["jobs"]["probe"]["steps"]

    def execute(self, name, **environment):
        """Execute a named workflow step with synthetic inputs; return process."""
        script = next(item["run"] for item in self.steps if item.get("name") == name)
        script = re.sub(r"\$\{\{\s*steps\.asn-db\.outputs\.month\s*\}\}", "2026-11", script)
        script = re.sub(r"\$\{\{\s*steps\.asn-db\.outputs\.previous\s*\}\}", "2026-10", script)
        script = re.sub(r"\$\{\{\s*runner\.os\s*\}\}", "Linux", script)
        script = script.replace(PIN, hashlib.sha256(self.fixture.read_bytes()).hexdigest())
        return subprocess.run(["bash", "-c", script], env=dict(self.environment, **environment),
                              capture_output=True, text=True, timeout=10)

    def downloads(self):
        """Count fake download invocations; return zero before the first call."""
        path = self.root / "downloads"
        return len(path.read_text().splitlines()) if path.exists() else 0

    def prepare_asn(self):
        """Replace kernel fixture with a valid compressed public ASN row."""
        (self.root / "asndb-cache").mkdir()
        self.fixture.write_bytes(gzip.compress(b'1.0.0.0,1.0.0.255,13335,"Cloudflare"\n'))

    def test_kernel_warm_hit_skips_download_and_corruption_refetches(self):
        first = self.execute("Install pinned kernel")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(self.downloads(), 1)
        second = self.execute("Install pinned kernel")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.downloads(), 1)
        archive = next((self.root / "mihomo-cache").glob("*.gz"))
        archive.write_bytes(b"corrupt")
        third = self.execute("Install pinned kernel")
        self.assertEqual(third.returncode, 0, third.stderr)
        self.assertEqual(self.downloads(), 2)

    def test_asn_warm_hit_uses_validated_cache_without_download(self):
        self.prepare_asn()
        first = self.execute("Fetch local ASN database")
        self.assertEqual(first.returncode, 0, first.stderr)
        second = self.execute("Fetch local ASN database")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(self.downloads(), 1)

    def test_failed_current_month_never_poisons_its_cache(self):
        self.prepare_asn()
        first = self.execute("Fetch local ASN database", FAIL_CURRENT="1")
        self.assertEqual(first.returncode, 0, first.stderr)
        cached = self.root / "asndb-cache"
        self.assertFalse((cached / "dbip-asn-2026-11.csv.gz").exists())
        self.assertTrue((cached / "dbip-asn-2026-10.csv.gz").exists())
        self.assertIn("cache-key=dbip-asn-Linux-2026-10", (self.root / "output").read_text())
        second = self.execute("Fetch local ASN database")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertTrue((cached / "dbip-asn-2026-11.csv.gz").exists())
        self.assertEqual(self.downloads(), 3)
        self.assertIn("cache-key=dbip-asn-Linux-2026-11", (self.root / "output").read_text())

    def test_corrupt_asn_cache_is_refetched(self):
        self.prepare_asn()
        (self.root / "asndb-cache/dbip-asn-2026-11.csv.gz").write_bytes(b"invalid")
        result = self.execute("Fetch local ASN database")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.downloads(), 1)

    def test_every_workflow_shell_step_parses(self):
        for step in self.steps:
            if "run" not in step:
                continue
            script = re.sub(r"\$\{\{.*?\}\}", "fixture", step["run"])
            result = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, step.get("name", "step") + result.stderr)


if __name__ == "__main__":
    unittest.main()
