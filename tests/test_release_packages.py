# SPDX-License-Identifier: AGPL-3.0-only
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(os.name == 'posix' and shutil.which('bash'), 'requires POSIX permissions and bash')
class ReleasePackageRetryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='release packages ')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'scripts').mkdir()
        script = (ROOT / 'scripts/build-release-packages.sh').read_text()
        script = script.split('\nbuild_package libvirt ', 1)[0]
        script += '\nbuild_package example packaging/example build.sh tests/check.py 1.0 example_1.0.dsc\n'
        (self.root / 'scripts/build-release-packages.sh').write_text(script)
        (self.root / 'tests').mkdir()
        (self.root / 'tests/check.py').write_text('')
        recipe = self.root / 'packaging/example'
        recipe.mkdir(parents=True)
        (recipe / 'build.sh').write_text('''set -eu
test ! -e "$OUTPUT_DIR/source/partial"
mkdir -p "$OUTPUT_DIR/source"
if [ "${FAIL_BUILD:-0}" = 1 ]; then
    printf partial > "$OUTPUT_DIR/source/partial"
    chmod a-w "$OUTPUT_DIR/source"
    exit 23
fi
printf 'local_version=1.0\\n' > "$OUTPUT_DIR/build-inputs.txt"
printf 'example 1.0 all\\n' > "$OUTPUT_DIR/binary-packages.txt"
printf source > "$OUTPUT_DIR/source/example_1.0.dsc"
(cd "$OUTPUT_DIR" && sha256sum build-inputs.txt binary-packages.txt source/example_1.0.dsc > SHA256SUMS)
''')
        self.docker = self.root / 'docker'
        self.docker.write_text('''#!/bin/bash
set -eu
while (($#)); do
    case $1 in
        -v)
            case $2 in
                *:/output) output=${2%:/output} ;;
                *:/recipe:ro) recipe=${2%:/recipe:ro} ;;
            esac
            shift 2 ;;
        debian:*) shift; break ;;
        *) shift ;;
    esac
done
printf 'container\\n' >> "$DOCKER_CALLS"
chmod -R u+w "$output"
export OUTPUT_DIR="$output"
printf -v output_quoted '%q' "$output"
arguments=()
for argument in "$@"; do
    argument=${argument//\\/output/$output_quoted}
    argument=${argument//\\/recipe/$recipe}
    arguments+=("$argument")
done
"${arguments[@]}"
''')
        self.docker.chmod(0o755)
        self.output = self.root / 'out/example'
        self.identity = {'user': 65534, 'group': 65534, 'extra_groups': []} if os.geteuid() == 0 else {}
        self.addCleanup(self.restore_permissions)

    def restore_permissions(self):
        for path in [self.root, *self.root.rglob('*')]:
            if path.is_dir():
                path.chmod(0o755)

    def run_build(self, fail=False):
        if self.identity:
            for path in [self.root, *self.root.rglob('*')]:
                os.chown(path, 65534, 65534)
        return subprocess.run(
            ['bash', str(self.root / 'scripts/build-release-packages.sh'), 'out'],
            env={**os.environ, 'NEX_DOCKER': str(self.docker),
                 'DOCKER_CALLS': str(self.root / 'docker-calls'), 'FAIL_BUILD': str(int(fail))},
            capture_output=True, text=True, **self.identity,
        )

    def test_cleans_unwritable_stale_output_before_building(self):
        source = self.output / 'source'
        source.mkdir(parents=True)
        (source / 'partial').write_text('partial')
        outside = self.root / 'keep'
        outside.write_text('keep')
        (source / 'outside-link').symlink_to(outside)
        source.chmod(0o555)
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((source / 'partial').exists())
        self.assertEqual(outside.read_text(), 'keep')
        self.assertTrue((self.root / 'out/example.inputs').is_file())
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('reusing the example build', result.stderr)
        self.assertEqual((self.root / 'docker-calls').read_text().splitlines(), ['container'])

    def test_failed_build_can_retry_without_reusing_partial_output(self):
        result = self.run_build(fail=True)
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertFalse((self.root / 'out/example.inputs').exists())
        self.assertTrue((self.output / 'source/partial').is_file())
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.output / 'source/partial').exists())
        self.assertTrue((self.root / 'out/example.inputs').is_file())
        self.assertEqual((self.root / 'docker-calls').read_text().splitlines(), ['container', 'container'])

    def test_reused_build_still_verifies_checksums(self):
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        (self.output / 'source/example_1.0.dsc').write_text('corrupt')
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('FAILED', result.stderr)
        self.assertEqual((self.root / 'docker-calls').read_text().splitlines(), ['container'])
