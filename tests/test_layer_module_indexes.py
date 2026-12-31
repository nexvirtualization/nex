# SPDX-License-Identifier: AGPL-3.0-only
"""Shared module indexes; depmod/modprobe are modeled, not kernel or hardware acceptance."""
import itertools
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from _support import ROOT, load_module

lf = load_module("scripts/layer-finalize.py")
KVER = "6.12.0-test"
MODDIR = Path("usr/lib/modules") / KVER


def put(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


def model_depmod(tree):
    """Index JSON module fixtures, including dependencies; no ELF parsing or kmod binary format."""
    modules = tree / MODDIR
    index = {}
    for module in modules.rglob("*.ko"):
        info = json.loads(module.read_text())
        index[info["name"]] = {"path": module.relative_to(modules).as_posix(), "deps": info["deps"]}
    (modules / "modules.dep.bin").write_text(json.dumps(index, sort_keys=True))
    (modules / "modules.dep").write_text("".join(
        f"{info['path']}: {' '.join(index[dep]['path'] for dep in info['deps'])}\n"
        for info in index.values()))


def model_run(command, **kwargs):
    if command[0] == "cp":
        shutil.copytree(command[-2], command[-1])
    elif command[0] == "depmod":
        model_depmod(Path(command[2]))
    else:
        raise AssertionError(command)


class SharedModuleIndexesTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.base, self.gpu, self.zfs = [self.root / name for name in ("base", "gpu", "zfs")]
        fixtures = (
            (self.base, "kernel/base.ko", "base", []),
            (self.gpu, "updates/nex-gpu-reset/vendor-reset.ko", "vendor_reset", ["base"]),
            (self.zfs, "updates/nex-zfs/spl.ko", "spl", ["base"]),
            (self.zfs, "updates/nex-zfs/zfs.ko", "zfs", ["spl", "base"]),
        )
        for root, path, name, deps in fixtures:
            put(root, MODDIR / path, json.dumps({"name": name, "deps": deps}))
        put(self.base, MODDIR / "modules.order", "kernel/base.ko\n")
        model_depmod(self.base)
        # The model does not use the usr-merge compatibility symlink; this also runs on Windows.
        self.enterContext(patch.object(lf.subprocess, "run", side_effect=model_run))
        self.enterContext(patch.object(lf.os, "symlink"))

    def index(self, layer, inputs=None):
        return lf.regen_modules(layer, self.base, inputs if inputs is not None else [self.gpu, self.zfs])

    def test_every_activation_and_merge_order_preserves_modules_and_dependencies(self):
        before = {p.relative_to(self.base): p.read_bytes() for p in self.base.rglob("*") if p.is_file()}
        self.index(self.gpu)
        self.index(self.zfs, [self.zfs, self.gpu])
        self.assertEqual((self.gpu / MODDIR / "modules.dep.bin").read_bytes(),
                         (self.zfs / MODDIR / "modules.dep.bin").read_bytes())
        self.assertEqual((self.gpu / MODDIR / "modules.dep").read_bytes(),
                         (self.zfs / MODDIR / "modules.dep").read_bytes())
        for active in ((), (self.gpu,), (self.zfs,), *itertools.permutations([self.gpu, self.zfs])):
            with self.subTest(active=[p.name for p in active]):
                merged = self.root / "merged"
                shutil.copytree(self.base, merged)
                for layer in active:
                    shutil.copytree(layer, merged, dirs_exist_ok=True)
                index = json.loads((merged / MODDIR / "modules.dep.bin").read_text())

                def probe(name, index=index, merged=merged):
                    info = index[name]
                    self.assertTrue((merged / MODDIR / info["path"]).is_file(), name)
                    for dep in info["deps"]:
                        probe(dep)

                probe("base")
                for layer, name in ((self.gpu, "vendor_reset"), (self.zfs, "zfs")):
                    if layer in active:
                        probe(name)
                    else:
                        self.assertFalse(any(merged.rglob(name.replace("_", "-") + ".ko")))
                self.assertEqual((merged / MODDIR / "modules.order").read_text(), "kernel/base.ko\n")
                shutil.rmtree(merged)
        self.assertEqual(before, {p.relative_to(self.base): p.read_bytes() for p in self.base.rglob("*") if p.is_file()})
        self.assertFalse((self.gpu / MODDIR / "updates/nex-zfs").exists())
        self.assertFalse((self.zfs / MODDIR / "updates/nex-gpu-reset").exists())

    def test_missing_or_wrong_kernel_companion_is_refused(self):
        missing = self.root / "missing"
        wrong = self.root / "wrong"
        put(wrong, "usr/lib/modules/6.12.1-test/updates/wrong.ko", "fixture")
        for tree in (missing, wrong):
            with self.subTest(tree=tree.name), self.assertRaises(lf.Failure):
                self.index(self.gpu, [tree])

    def test_conflicting_module_bytes_are_refused(self):
        conflict = self.root / "conflict"
        put(conflict, MODDIR / "updates/nex-gpu-reset/vendor-reset.ko", "different module build")
        with self.assertRaisesRegex(lf.Failure, "conflicting module"):
            self.index(self.gpu, [conflict])


@unittest.skipUnless(shutil.which("sh"), "needs a POSIX shell")
class ModuleLayerBuildTest(unittest.TestCase):
    def test_gpu_reset_layer_prepares_its_module_and_cluster_layer_skips_module_builds(self):
        for reuse in ("0", "1"):
            with self.subTest(reuse=reuse), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                scripts = root / "scripts"
                scripts.mkdir()
                layers = root / "image/mkosi.images"
                layers.mkdir(parents=True)
                (layers / "build-layer.sh").write_text((ROOT / "image/mkosi.images/build-layer.sh").read_text(), newline="\n")
                for name in ("nex-gpu-reset", "nex-cluster"):
                    put(layers, Path(name) / "layer.packages", "example-package\n")
                put(root, "image/snapshot", "20300101T000000Z\n")
                put(root, "out/base/usr/lib/os-release", "BUILD_ID=test-1\n")
                builder = scripts / "build-vendor-reset-module.sh"
                builder.write_text(
                    '#!/bin/sh\nset -eu\necho "vendor-reset-module" >> "$NEX_TEST_BUILDS"\n'
                    'while [ "$1" != --out ]; do shift; done\nmkdir -p "$2"\n', newline="\n")
                builder.chmod(0o755)
                docker = root / "docker"
                docker.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$NEX_TEST_DOCKER"\n', newline="\n")
                docker.chmod(0o755)
                env = {k: v for k, v in os.environ.items() if not k.startswith("NEX_")}
                env.update(NEX_IMAGE_OUT=(root / "out").as_posix(), NEX_DOCKER=docker.as_posix(),
                           NEX_TOOLS_IMAGE="fixture", NEX_DEV_KEY="1", NEX_REUSE_MODULES=reuse,
                           NEX_TEST_BUILDS=(root / "builds").as_posix(), NEX_TEST_DOCKER=(root / "args").as_posix())
                for name in ("nex-gpu-reset", "nex-gpu-reset", "nex-cluster"):
                    result = subprocess.run(["sh", (layers / "build-layer.sh").as_posix(), name],
                                            env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    args = (root / "args").read_text().splitlines()
                    module_args = next((a for a in args if a.startswith("MODULE_ARGS=")), "")
                    if name == "nex-cluster":
                        self.assertEqual(module_args, "MODULE_ARGS=")
                    else:
                        self.assertEqual(module_args, "MODULE_ARGS=--module-tree /out/vendor-reset-module")
                        mkosi = next(a for a in args if a.startswith("MKOSI_ARGS="))
                        self.assertIn("/out/gpu-reset-deb", mkosi)
                    self.assertIn("$MODULE_ARGS", (root / "args").read_text())
                self.assertEqual((root / "builds").read_text().splitlines(),
                                 ["vendor-reset-module"] * (2 if reuse == "0" else 1))


if __name__ == "__main__":
    unittest.main()
