# SPDX-License-Identifier: AGPL-3.0-only
"""build-layer.sh must run under scripts/ci-docker.sh, which already mounts /cache."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class BuildLayerMountTests(unittest.TestCase):
    def test_no_two_mounts_share_a_destination_through_ci_docker(self):
        with tempfile.TemporaryDirectory() as fake, tempfile.TemporaryDirectory(dir=ROOT) as out:
            osrel = Path(out) / "base/usr/lib/os-release"
            osrel.parent.mkdir(parents=True)
            osrel.write_text('BUILD_ID="test-build"\n')
            log = Path(fake) / "calls"
            docker = Path(fake) / "docker"
            docker.write_text(f"#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{log.as_posix()}'\n")
            docker.chmod(0o755)
            workspace = subprocess.run(["sh", "-c", 'cd "$1" && pwd', "sh", str(ROOT)],
                                       capture_output=True, text=True, check=True).stdout.strip()
            env = dict(os.environ, PATH=f"{fake}{os.pathsep}{os.environ['PATH']}",
                       GITHUB_WORKSPACE=workspace, NEX_HOST_WORKSPACE="/host/ws",
                       NEX_DOCKER=f"{workspace}/scripts/ci-docker.sh", NEX_TOOLS_IMAGE="stub-tools",
                       NEX_IMAGE_OUT=out)
            result = subprocess.run(["sh", str(ROOT / "image/mkosi.images/build-layer.sh"), "nex-cluster"],
                                    env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            runs = [line.split() for line in log.read_text().splitlines() if line.startswith("run ")]
            self.assertEqual(len(runs), 1, runs)
            args = runs[0]
            dests = [args[i + 1].split(":")[1] for i, a in enumerate(args) if a == "-v"]
            self.assertEqual(len(dests), len(set(dests)), dests)
            self.assertIn("--cache-dir /mkosi-cache", log.read_text())


if __name__ == "__main__":
    unittest.main()
