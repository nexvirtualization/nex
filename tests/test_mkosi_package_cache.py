# SPDX-License-Identifier: AGPL-3.0-only
"""Image build containers keep what they download: mkosi's packages and the cluster layer's retained binaries.

mkosi 25.3 keeps incremental images in --cache-dir and downloaded packages in --package-cache-dir, whose default is a
directory inside the container: without the flag every build downloads every package again. The build scripts run against
a recording stand-in for docker. The command each container would run is then replayed with only the environment that
container was given (what scripts/ci-docker.sh adds with -e arrives there, nothing of the host's does) against stand-ins
for mkosi and python3, so every path is the one the container would use.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SNAPSHOT = (ROOT / "image/snapshot").read_text().strip()
FLAGS_WITH_VALUE = ("-v", "-e", "-w", "--cpus", "--memory")
# step: script, arguments, the tools replayed from its containers, mirror and sandbox tree of its mkosi
STEPS = {
    "base": ("image/build.sh", ["base"], ["mkosi"], "https://snapshot-cloudflare.debian.org/archive/debian/", "sandbox"),
    "controller": ("image/build.sh", ["controller"], ["mkosi", "python3"],
                   "https://snapshot-cloudflare.debian.org/archive/debian/", "sandbox"),
    "release": ("image/build.sh", ["release"], ["python3"], None, None),
    "layer": ("image/mkosi.images/build-layer.sh", ["nex-cluster"], ["mkosi"],
              "https://snapshot.debian.org/archive/debian/", "sandbox-layers"),
}
DOCKER = """\
    import json, os, sys
    with open(os.environ["FAKE_DOCKER_LOG"], "a") as log:
        log.write(json.dumps(sys.argv[1:]) + "\\n")
    """
TOOL = """\
    import json, os, sys
    with open(os.environ["FAKE_TOOL_LOG"], "a") as log:
        log.write(json.dumps({"tool": os.path.basename(sys.argv[0]), "args": sys.argv[1:],
                              "env": {k: v for k, v in os.environ.items() if k.startswith("NEX_")}}) + "\\n")
    """
# image/build.sh compiles two static binaries on the host before it starts a container.
GO = '#!/bin/sh\n[ "$1" = build ] || exit 0\nwhile [ $# -gt 0 ]; do\n    if [ "$1" = -o ]; then : > "$2"; fi\n    shift\ndone\n'
# The package archive: it names each file, its size and its SHA-256 the way a signed index does.
APT = '''\
    import hashlib, json, os, sys
    from pathlib import Path
    args = sys.argv[1:]
    archive = Path(os.environ["FAKE_ARCHIVE"])
    specs = args[args.index("download") + 1:]

    def file_name(spec):
        package, version = spec.split("=", 1)
        name, architecture = package.split(":")
        return f"{name}_{version.replace(':', '%3a')}_{architecture}.deb"

    fetched = []
    if "--print-uris" in args:
        # Like APT: in file name order, and leaving out the files that are already in the working directory.
        for file in sorted(file_name(spec) for spec in specs if not Path(file_name(spec)).exists()):
            data = (archive / file).read_bytes()
            print(f"'https://deb.example.test/pool/{file}' {file} {len(data)} SHA256:{hashlib.sha256(data).hexdigest()}")
    else:
        for file in map(file_name, specs):
            # Like APT, a file of the right size counts as downloaded.
            if not Path(file).exists() or Path(file).stat().st_size != (archive / file).stat().st_size:
                Path(file).write_bytes((archive / file).read_bytes())
                fetched.append(file)
    with open(os.environ["FAKE_APT_LOG"], "a") as log:
        log.write(json.dumps({"args": args, "fetched": fetched}) + "\\n")
    '''
PACKAGES = (("alpha", "1.0-1", "amd64"), ("beta", "1:2.0-1", "amd64"), ("gamma", "3.0~rc1-1+b1", "all"))


def stub(path, body):
    path.write_text(body if body.startswith("#!") else f"#!{sys.executable}\n" + textwrap.dedent(body))
    path.chmod(0o755)


def option(args, name):
    return args[args.index(name) + 1] if name in args else None


def container(run):
    """The environment and the command of a recorded `docker run`: a container starts with none of the host's environment."""
    env, i = {}, 1
    while run[i].startswith("-"):
        if run[i] == "-e":
            name, _, value = run[i + 1].partition("=")
            env[name] = value
        i += 2 if run[i] in FLAGS_WITH_VALUE else 1
    return env, run[i + 1:]  # run[i] is the image


def mounts(run):
    return [tuple(spec.split(":")[:2]) for flag, spec in zip(run, run[1:]) if flag == "-v"]


def statement(script, first, last):
    """The lines of a container script from the line that is `first` to the line that is `last`, both included."""
    lines = script.splitlines()
    start = next(i for i, line in enumerate(lines) if first(line))
    return "\n".join(lines[start:next(i for i in range(start, len(lines)) if last(lines[i])) + 1])


def mkosi_statement(script):
    """The mkosi command, with its continuation lines, in the script a layer container runs."""
    return statement(script, lambda line: line.lstrip().startswith("mkosi --directory"),
                     lambda line: not line.endswith("\\"))


@unittest.skipUnless(os.name == "posix" and shutil.which("sh"), "needs a POSIX shell and symlinks")
class ContainerBuilds(unittest.TestCase):
    def setUp(self):
        # Inside the workspace: scripts/ci-docker.sh refuses bind-mount sources anywhere else.
        temporary = tempfile.TemporaryDirectory(dir=ROOT, prefix="nex-test-")
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.bin, self.tools = self.work / "bin", self.work / "tools"
        self.bin.mkdir()
        self.tools.mkdir()
        stub(self.bin / "docker", DOCKER)
        stub(self.bin / "go", GO)
        for name in ("mkosi", "python3"):
            stub(self.tools / name, TOOL)

    def build(self, step, through_wrapper):
        """Run a build script against the recording docker: the `docker run` argument lists it made."""
        script, args = STEPS[step][:2]
        base = self.work / f"{step}-{'ci' if through_wrapper else 'direct'}"
        out, cache, payload = base / "out", base / "cache", base / "payload"
        (out / "base/usr/lib").mkdir(parents=True)
        payload.mkdir()
        (out / "base/usr/lib/os-release").write_text('BUILD_ID="test-build"\n')
        env = {k: v for k, v in os.environ.items() if not k.startswith("NEX_")}
        env.update(PATH=f"{self.bin}{os.pathsep}{env['PATH']}", FAKE_DOCKER_LOG=str(base / "docker.log"),
                   NEX_IMAGE_OUT=str(out), NEX_MKOSI_CACHE=str(cache), NEX_CONTROLLER_PAYLOAD=str(payload),
                   NEX_TOOLS_IMAGE="stub-tools", NEX_DOCKER=str(self.bin / "docker"), NEX_DEV_KEY="1")
        if through_wrapper:
            env.update(NEX_DOCKER=str(ROOT / "scripts/ci-docker.sh"), GITHUB_WORKSPACE=str(ROOT),
                       NEX_HOST_WORKSPACE="/host/ws")
        result = subprocess.run(["sh", str(ROOT / script), *args], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        calls = [json.loads(line) for line in (base / "docker.log").read_text().splitlines()]
        return [call for call in calls if call[0] == "run"]


class MkosiPackageCacheTests(ContainerBuilds):
    def replay(self, step, runs):
        """What the containers start: the mkosi and source-bundle commands, run with a container's environment."""
        log = self.work / "tools.log"
        log.unlink(missing_ok=True)
        for run in runs:
            env, command = container(run)
            if step == "layer":  # one script holds the whole build: run only its mkosi command
                command = ["sh", "-eu", "-c", mkosi_statement(command[-1])]
            elif "mkosi" not in command and not any(part.endswith("build-source-bundle.py") for part in command):
                continue
            subprocess.run(command, check=True, capture_output=True, env={
                **env, "PATH": f"{self.tools}{os.pathsep}/usr/bin:/bin", "FAKE_TOOL_LOG": str(log)})
        return [json.loads(line) for line in log.read_text().splitlines()]

    def check(self, through_wrapper, packages, downloads, destination, volume=None):
        for step, (_, _, tools, mirror, sandbox) in STEPS.items():
            with self.subTest(step=step):
                runs = self.build(step, through_wrapper)
                replayed = self.replay(step, runs)
                self.assertEqual([call["tool"] for call in replayed], tools)
                # What survives the container: the named volume of the wrapper, or the host's cache directory.
                cache_runs = [run for run in runs if destination in {m for _, m in mounts(run)}]
                self.assertTrue(cache_runs, f"{step}: no container mounted {destination}")
                sources = {mounted: source for source, mounted in mounts(cache_runs[0])}
                self.assertIn(destination, sources)
                if volume:
                    self.assertEqual(sources[destination], volume)
                for call in replayed:
                    if call["tool"] != "mkosi":
                        self.assertEqual(call["env"]["NEX_DOWNLOADS"], downloads)
                        continue
                    args = call["args"]
                    self.assertEqual(option(args, "--package-cache-dir"), packages)
                    # The packages come from the snapshot only, and no incremental image stands in for installing them.
                    self.assertEqual(option(args, "--cache-dir"), "/mkosi-cache")
                    self.assertFalse("--incremental" in args, "mkosi must not reuse an incremental image")
                    self.assertEqual(option(args, "--mirror"), mirror + SNAPSHOT + "/")
                    self.assertIn(f"--sandbox-tree=/out/{sandbox}", args)

    def test_a_direct_build_keeps_downloads_in_the_mounted_mkosi_cache(self):
        self.check(False, "/mkosi-cache/packages", "/mkosi-cache/downloads", "/mkosi-cache")

    def test_ci_docker_keeps_downloads_on_the_durable_volume(self):
        self.check(True, "/cache/mkosi-packages", "/cache/downloads", "/cache", "nex-build-cache")


class RetainedPackagesTests(ContainerBuilds):
    """The cluster layer retains the Debian binaries it is made of. Between builds they must stay exactly what the
    signed index names."""

    def setUp(self):
        super().setUp()
        stub(self.bin / "apt-get", APT)
        self.archive = self.work / "archive"
        self.archive.mkdir()
        self.packages = PACKAGES
        self.debs = {}
        for number, (name, version, architecture) in enumerate(PACKAGES):
            file = f"{name}_{version.replace(':', '%3a')}_{architecture}.deb"
            self.debs[file] = (name * (50 + number)).encode()
            (self.archive / file).write_bytes(self.debs[file])
        # The part of the layer script that retains the closure, with the container's directories made local.
        (run,) = self.build("layer", False)
        block = statement(container(run)[1][-1], lambda line: line == "        (", lambda line: line == "        )")
        places = {"/out/": f"{self.work}/out/", "/pkgs": f"{self.work}/pkgs", "/nex/": f"{ROOT}/",
                  "/mkosi-cache": f"{self.work}/mkosi-cache"}
        self.block = re.sub("|".join(map(re.escape, places)), lambda found: places[found.group()], block)

    def retain(self, downloads=None):
        """Run the retention step in a fresh closure directory: that directory, and the calls it made to APT."""
        closure = self.work / "out/nex-cluster-debian"
        shutil.rmtree(closure, ignore_errors=True)
        closure.mkdir(parents=True)
        (closure / "layer.packages").write_text("".join(f"{name}\t{version}\t{arch}\n" for name, version, arch in self.packages))
        log = self.work / "apt.log"
        log.unlink(missing_ok=True)
        env = {k: v for k, v in os.environ.items() if k != "NEX_DOWNLOADS"}
        env.update(PATH=f"{self.bin}{os.pathsep}{env['PATH']}", apt_layer="-o Acquire::Check-Valid-Until=false",
                   SNAPSHOT=SNAPSHOT, FAKE_ARCHIVE=str(self.archive), FAKE_APT_LOG=str(log))
        if downloads:
            env["NEX_DOWNLOADS"] = str(downloads)
        result = subprocess.run(["sh", "-eu", "-c", self.block], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return closure, [json.loads(line) for line in log.read_text().splitlines()]

    @staticmethod
    def fetched(calls):
        return sorted(file for call in calls for file in call["fetched"])

    @staticmethod
    def names(directory):
        return sorted(path.name for path in directory.glob("*.deb"))

    def test_the_next_build_downloads_nothing_and_keeps_exactly_the_closure(self):
        volume = self.work / "volume"
        kept = volume / "image-packages" / SNAPSHOT
        kept.mkdir(parents=True)
        (kept / "unrelated_1_amd64.deb").write_bytes(b"left by an earlier build")
        sums = "".join(f"{hashlib.sha256(self.debs[file]).hexdigest()}  ./{file}\n" for file in sorted(self.debs))
        for downloaded in (sorted(self.debs), []):
            closure, calls = self.retain(volume)
            self.assertEqual(self.fetched(calls), downloaded)
            self.assertEqual(self.names(closure), sorted(self.debs))
            self.assertEqual((closure / "SHA256SUMS").read_text(), sums)

    def test_local_packages_are_copied_with_their_source_and_never_downloaded(self):
        local = self.work / "pkgs/core-local"
        (local / "source").mkdir(parents=True)
        (local / "source/local-pkg_1.0+nex1.dsc").write_text("retained source")
        (local / "local-pkg_1.0+nex1_amd64.deb").write_bytes(b"built by Nex")
        self.packages = (*PACKAGES, ("local-pkg", "1.0+nex1", "amd64"))
        closure, calls = self.retain(self.work / "volume")
        asked = {spec for call in calls for spec in call["args"][call["args"].index("download") + 1:]}
        self.assertEqual(asked, {f"{name}:{arch}={version}" for name, version, arch in PACKAGES})
        self.assertEqual(self.names(closure), sorted([*self.debs, "local-pkg_1.0+nex1_amd64.deb"]))
        self.assertEqual((closure / "local-sources/local-pkg/local-pkg_1.0+nex1.dsc").read_text(), "retained source")

    def test_the_cache_is_the_mounted_mkosi_cache_unless_the_wrapper_named_one(self):
        self.retain()
        self.assertEqual(self.names(self.work / "mkosi-cache/downloads/image-packages" / SNAPSHOT), sorted(self.debs))
        volume = self.work / "volume"
        self.retain(volume)
        self.assertEqual(self.names(volume / "image-packages" / SNAPSHOT), sorted(self.debs))

    def test_a_cached_file_that_is_not_what_the_index_names_is_replaced_not_retained(self):
        volume = self.work / "volume"
        self.retain(volume)
        beta = next(file for file in self.debs if file.startswith("beta_"))
        cached = volume / "image-packages" / SNAPSHOT / beta
        cached.write_bytes(b"x" * len(self.debs[beta]))  # the size APT checks, not the contents
        closure, calls = self.retain(volume)
        self.assertEqual(self.fetched(calls), [beta])
        self.assertEqual((closure / beta).read_bytes(), self.debs[beta])
        self.assertEqual(cached.read_bytes(), self.debs[beta])


if __name__ == "__main__":
    unittest.main()
