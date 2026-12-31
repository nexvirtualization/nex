# SPDX-License-Identifier: AGPL-3.0-only
"""Storage client delivery uses Debian-native clients and OpenZFS DKMS."""
import json
import os
import shlex
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HOST_CLIENTS = {"nfs-common", "libnfs-utils", "open-iscsi"}
CLIENTS = HOST_CLIENTS | {"cifs-utils", "smbclient"}
CLUSTER_PACKAGES = {"sanlock", "python3-sanlock", "libvirt-daemon-plugin-sanlock", "lvm2", "lvm2-lockd", "multipath-tools"}


class StoragePackagingTests(unittest.TestCase):
    def test_cluster_packages_are_not_deb_dependencies(self):
        core = (ROOT / "packaging/core-local/build-inside.sh").read_text()
        for package in CLUSTER_PACKAGES:
            self.assertNotRegex(core, rf"(?m)^(?:Depends|Recommends):.*\b{package}\b")

    def test_cluster_layer_ships_only_the_lease_and_multipath_stack_and_enables_nothing(self):
        layer = ROOT / "image/mkosi.images/nex-cluster"
        packages = {line.strip() for line in (layer / "layer.packages").read_text().splitlines()
                    if line.strip() and not line.startswith("#")}
        self.assertEqual(packages, CLUSTER_PACKAGES)
        # Core enables wdmd, sanlock, lvmlockd and multipathd from cluster state; the stock wdmd unit loads softdog itself.
        spec = json.loads((layer / "layer.json").read_text())
        self.assertEqual(spec["units_enable"], [])
        self.assertEqual(spec["busy_units"], ["sanlock.service", "wdmd.service", "lvmlockd.service", "multipathd.service"])
        # Native-unit drop-ins adapt late layer activation and preserve shutdown lifetime ordering.
        extra = layer / "mkosi.extra/usr/lib/systemd"
        self.assertTrue(all(p.parent.name.endswith(".d") for p in extra.rglob("*") if p.is_file()))
        # Multipath maps exist before shared LVM lockspaces start, and outlive them at shutdown.
        system = extra / "system"
        self.assertIn("After=iscsid.service", (system / "multipathd.service.d/10-nex-layer.conf").read_text().splitlines())
        for unit in ("lvmlocks.service", "lvmlockd.service"):
            after = [line for line in (system / f"{unit}.d/10-nex-layer.conf").read_text().splitlines()
                     if line.startswith("After=")]
            self.assertIn("multipathd.service", " ".join(after).split(), unit)

    def test_depends_drop_every_layer_package_and_keep_host_and_smb_tools(self):
        build = (ROOT / "packaging/core-local/build-inside.sh").read_text()
        start = build.index('cat > "$pkg/DEBIAN/control"')
        end = build.index('chmod -R a+rX "$pkg/usr"')
        with tempfile.TemporaryDirectory(prefix="nex-image-depends-") as directory:
            pkg = Path(directory)
            (pkg / "DEBIAN").mkdir()
            script = f'set -eu\npkg={pkg}\nNEX_VERSION=1\n' + build[start:end]
            subprocess.run(["bash", "-c", script], check=True)
            fields = dict(line.split(": ", 1) for line in (pkg / "DEBIAN/control").read_text().splitlines()
                          if not line.startswith(" ") and ": " in line)
        depends = {item.strip() for item in fields["Depends"].split(",")}
        layers = CLUSTER_PACKAGES | {"zfs-dkms", "zfsutils-linux", "linux-headers-amd64"}
        self.assertFalse(layers & depends, sorted(layers & depends))
        self.assertNotIn("Recommends", fields)
        self.assertTrue(CLIENTS <= depends)

    def test_installer_carries_the_cluster_layer_source_closure(self):
        installer = (ROOT / 'installer/build.sh').read_text()
        self.assertIn('layer_args=(--component-dir "$layer_sources" --source-input "$layer_sources")', installer)
        self.assertEqual(installer.count('"${layer_args[@]}"'), 3)
        self.assertIn('image_snapshot=$(cat /work/image/snapshot)', installer)
        layer = (ROOT / 'image/mkosi.images/build-layer.sh').read_text()
        self.assertLess(layer.index('comm -13 '), layer.index('python3 /nex/scripts/layer-finalize.py'))
        self.assertIn('["download_binaries"]', layer)
        self.assertIn('cp "$local_deb" .', layer)
        self.assertIn('cp -a "$local_source" "local-sources/$package"', layer)

    def test_repository_dockerfiles_work_without_buildkit(self):
        # BuildKit-only syntax breaks a release build on a Docker install without buildx, and
        # only after the appliance and Core package have already been rebuilt.
        # Only repository Dockerfiles: untracked scratch trees (old extracted sources under
        # .cache, build output, vendored modules) are not what an ISO build uses.
        skip = {'.cache', '.git', 'dist', 'vendor'}
        for name in sorted(p.relative_to(ROOT).as_posix() for p in ROOT.glob('**/Dockerfile*')
                           if 'node_modules' not in p.parts and p.relative_to(ROOT).parts[0] not in skip):
            self.assertNotRegex((ROOT / name).read_text(), r'(?m)^(COPY|ADD|RUN)\s+--(chmod|chown|link|mount)',
                                f'{name} needs BuildKit; the legacy builder cannot run it')

    def test_local_core_includes_native_storage_clients(self):
        package = (ROOT / "packaging/core-local/build-inside.sh").read_text()
        self.assertTrue(all(client in package for client in HOST_CLIENTS))

    def test_iscsi_tcp_is_loaded_at_boot_because_the_sandboxed_agent_cannot_load_it(self):
        # iscsiadm under ProtectKernelModules=yes fails target discovery unless iscsi_tcp is already loaded.
        unit = (ROOT / "packaging/core-local/nex-core-local.service").read_text()
        self.assertIn("ProtectKernelModules=yes", unit)
        modules = [line.strip() for line in (ROOT / "packaging/core-local/nex-iscsi.conf").read_text().splitlines()
                   if line.strip() and not line.startswith("#")]
        self.assertEqual(modules, ["iscsi_tcp"])
        build = (ROOT / "packaging/core-local/build-inside.sh").read_text()
        self.assertIn('install -m644 packaging/core-local/nex-iscsi.conf "$pkg/etc/modules-load.d/nex-iscsi.conf"', build)
        self.assertIn("/etc/modules-load.d/nex-iscsi.conf\\n' > \"$pkg/DEBIAN/conffiles\"", build)

    def test_agent_sandbox_allows_only_core_owned_storage_recovery_paths(self):
        unit = (ROOT / "packaging/systemd/nex-core-agent.service").read_text()
        for path in ("/var/lib/nex/storage",
                     "/var/lib/nex/agent/storage-credentials",
                     "/etc/systemd/system",
                     "/var/lib/iscsi",
                     "/run/lock/iscsi"):
            self.assertIn("ReadWritePaths=-" + path, unit)
        self.assertNotIn("ReadWritePaths=-/var/lib/nex/agent/storage\n", unit)

    def test_packaged_qemu_prepare_hook_uses_the_local_core_guard(self):
        hook = (ROOT / "packaging/core-local/nex-storage-guard.sh").read_text()
        build = (ROOT / "packaging/core-local/build-inside.sh").read_text()
        self.assertIn('[ "${3:-}" = begin ] || exit 0', hook)
        command = '/usr/lib/nex/nex-core-local storage-guard --state-dir /var/lib/nex/agent'
        self.assertIn('prepare) exec ' + command + ' ;;', hook)
        self.assertIn('started) ' + command + ' --started-domain "$1" || : ;;', hook)
        self.assertIn('$pkg/etc/libvirt/hooks/qemu.d', build)
        self.assertIn('packaging/core-local/nex-storage-guard.sh "$pkg/etc/libvirt/hooks/qemu.d/nex-storage-guard"', build)
        self.assertNotIn('/etc/libvirt/hooks/qemu\n', build)

    def test_started_hook_preserves_prepared_witness_when_native_status_is_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'nex-core-local'
            subprocess.run(['go', 'build', '-o', str(binary), './cmd/nex-core-local'], cwd=ROOT, check=True)
            state = root / 'state'
            journals = state / 'journal'
            journals.mkdir(parents=True)
            # Relocate the two install paths. The hook, CLI dispatch and Core guard run together.
            script = (ROOT / 'packaging/core-local/nex-storage-guard.sh').read_text()
            hook = root / 'hook'
            hook.write_text(script.replace('/usr/lib/nex/nex-core-local', shlex.quote(str(binary)))
                            .replace('/var/lib/nex/agent', shlex.quote(str(state))))
            vm_id = '11111111-1111-4111-8111-111111111111'
            name = 'nex-hook-test-' + root.name
            xml = f'<domain id="7"><name>{name}</name><uuid>{vm_id}</uuid></domain>'
            def invoke(operation, stdin):
                return subprocess.run(['sh', str(hook), name, operation, 'begin', '-'],
                                      input=stdin, capture_output=True, text=True, timeout=15)

            refused = invoke('prepare', '<broken>')
            self.assertNotEqual(refused.returncode, 0)
            self.assertIn('invalid storage startup domain XML', refused.stderr)
            witness = journals / f'snapshot-start-writer-{vm_id}.witness'
            prepared = json.dumps({'operation_id': 'start-test', 'epoch': 1, 'spec_sha256': 'a' * 64,
                                   'VMID': vm_id, 'DomainID': 7,
                                   'Boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip()})
            witness.write_text(prepared)
            started = invoke('started', xml)
            self.assertEqual(started.returncode, 0, started.stderr)
            self.assertIn('libvirt start status does not identify the launched VM', started.stderr)
            self.assertEqual(started.stdout, '')
            self.assertEqual(witness.read_text(), prepared)


class SharedLVMShutdownTests(unittest.TestCase):
    def shutdown(self, groups, **failures):
        # Simulate the native CLI effects, not block devices: stop-all releases leases
        # but only vgchange --lockstop removes an open sanlock hidden LV.
        layer = ROOT / "image/mkosi.images/nex-cluster/mkosi.extra"
        commands = [["lvmlockctl", "--stop-lockspaces", "--wait", "1"]]
        for line in (layer / "usr/lib/systemd/system/lvmlocks.service.d/10-nex-layer.conf").read_text().splitlines():
            if line.startswith("ExecStop="):
                value = shlex.split(line.partition("=")[2])
                if value:
                    commands.append(value)
                else:
                    commands.clear()
        with tempfile.TemporaryDirectory(prefix="nex-lvm-stop-") as directory:
            base = Path(directory)
            state = base / "state.json"
            state.write_text(json.dumps({"groups": groups, **failures}))
            native = f"#!{sys.executable}\n" + """
import json, os, sys
from pathlib import Path
path = Path(os.environ["NEX_LVM_TEST_STATE"])
state = json.loads(path.read_text())
code = 0
arguments = sys.argv[1:]
if Path(sys.argv[0]).name == "lvmlockctl":
    if len(arguments) == 2 and set(arguments) == {"--info", "--dump"}:
        code = state.get("enumeration_error", 0)
        if not code:
            for name, group in state["groups"].items():
                if group["lease"]:
                    print("info=ls vg_name=" + name + " lm_type=" + group["kind"])
            for row in state.get("other_rows", []):
                print(row)
    elif arguments == ["--stop-lockspaces", "--wait", "1"]:
        state["stop_all_attempted"] = True
        code = state.get("stop_all_error", 0)
        if not code:
            for group in state["groups"].values():
                if not group.get("active"):
                    group["lease"] = False
    else:
        sys.exit("unsupported modeled lvmlockctl arguments")
elif Path(sys.argv[0]).name == "timeout":
    signal, seconds, command, action, separator, name = arguments
    assert (signal, command, action, separator) == ("--signal=KILL", "vgchange", "-an", "--")
    budget = int(seconds.removesuffix("s"))
    state.setdefault("attempts", []).append([name, budget])
    group = state["groups"][name]
    duration = group.get("deactivation_seconds", 1)
    state["now"] = state.get("now", 0) + min(duration, budget)
    if duration > budget:
        code = 137
    elif group.get("held", 0):
        group["held"] -= 1
        code = 5
    else:
        group["active"] = False
elif Path(sys.argv[0]).name == "date":
    print(state.get("now", 0))
elif Path(sys.argv[0]).name == "sleep":
    state["now"] = state.get("now", 0) + 1
    state["slept"] = state.get("slept", 0) + 1
else:
    if arguments[:1] != ["--lockstop"] or not (len(arguments) == 2 or len(arguments) == 3 and arguments[1] == "--"):
        sys.exit("unsupported modeled vgchange arguments")
    name = sys.argv[-1]
    state.setdefault("lockstop_order", []).append(name)
    if name in state.get("stall_lockstop", []):
        state["groups_at_stall"] = state["groups"].copy()
    code = state.get("vg_errors", {}).get(name, 0)
    group = state["groups"][name]
    if group.get("active"):
        code = 5
    if not code and group["lease"]:
        group["lease"] = False
        group["mapping"] = False
if code:
    print(Path(sys.argv[0]).name + " failed: " + " ".join(arguments), file=sys.stderr)
path.write_text(json.dumps(state))
sys.exit(code)
"""
            for name in ("lvmlockctl", "vgchange", "sleep", "date", "timeout"):
                binary = base / name
                binary.write_text(native)
                binary.chmod(0o755)
            environment = {**os.environ, "PATH": str(base) + os.pathsep + os.environ["PATH"],
                           "NEX_LVM_TEST_STATE": str(state)}
            result = subprocess.CompletedProcess([], 0, "", "")
            for command in commands:
                for i, argument in enumerate(command):
                    if argument.startswith("/usr/lib/nex/"):
                        script = base / Path(argument).name
                        script.write_text((layer / argument.lstrip("/")).read_text())
                        command[i] = str(script)
                # Each modeled command is a new process, so a busy machine needs longer than the virtual deadline.
                result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=60)
                if result.returncode != 0:
                    break
            return result, json.loads(state.read_text())

    def test_hidden_only_sanlock_vgs_are_deactivated_before_leases_are_stopped(self):
        groups = {name: {"kind": "sanlock", "lease": True, "mapping": True}
                  for name in ("nex_internal", "registered-vg.1+")}
        groups["unrelated"] = {"kind": "dlm", "lease": True, "mapping": True}
        groups["not_a_lockspace"] = {"kind": "sanlock", "lease": False, "mapping": True}
        result, state = self.shutdown(groups, other_rows=["info=lv vg_name=not_a_lockspace lm_type=sanlock"])
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("nex_internal", "registered-vg.1+"):
            self.assertFalse(state["groups"][name]["mapping"], "hidden LV remained after its lease was released")
        self.assertTrue(state["groups"]["unrelated"]["mapping"])
        self.assertTrue(state["groups"]["not_a_lockspace"]["mapping"])
        self.assertTrue(state["stop_all_attempted"])
        self.assertTrue(all(not group["lease"] for group in state["groups"].values()))

    def test_lvs_a_killed_guest_still_holds_are_deactivated_before_the_lock_stop(self):
        # A guest killed at the libvirt-guests timeout can briefly hold its disks and block lockspace
        # shutdown. If sanlock retains the lockspace past iSCSI logout, the watchdog can reset the host.
        groups = {"shared": {"kind": "sanlock", "lease": True, "mapping": True, "active": True, "held": 3}}
        result, state = self.shutdown(groups)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(state["groups"]["shared"]["active"])
        self.assertFalse(state["groups"]["shared"]["mapping"], "the lockspace's hidden LV was left behind")
        self.assertEqual(state["slept"], 3)

    def test_lvs_that_stay_open_share_one_wait_and_are_reported(self):
        groups = {name: {"kind": "sanlock", "lease": True, "mapping": True, "active": True, "held": 1000}
                  for name in ("first", "second")}
        result, state = self.shutdown(groups)
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertEqual(state["slept"], 10, "command time counts toward the shared 30 s deadline")
        self.assertEqual(state["now"], 30)
        self.assertTrue(all(group["lease"] for group in state["groups"].values()))
        self.assertEqual(result.stderr.splitlines(), [
            "vgchange failed: --lockstop -- first", "vgchange failed: --lockstop -- second"])
        self.assertTrue(all(group["mapping"] for group in state["groups"].values()))
        self.assertTrue(state["stop_all_attempted"])

    def test_slow_deactivation_leaves_time_to_stop_lockspaces(self):
        groups = {
            "slow": {"kind": "sanlock", "lease": True, "mapping": True, "active": True,
                     "deactivation_seconds": 90},
            "recoverable": {"kind": "sanlock", "lease": True, "mapping": True, "active": True},
        }
        result, state = self.shutdown(groups, stall_lockstop=["slow"])
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertEqual(state["lockstop_order"], ["recoverable", "slow"])
        self.assertFalse(state["groups_at_stall"]["recoverable"]["lease"])
        self.assertEqual(state["attempts"][:2], [["slow", 3], ["recoverable", 3]])
        self.assertEqual(state["now"], 30)
        self.assertTrue(state["groups"]["slow"]["lease"])
        self.assertFalse(state["groups"]["recoverable"]["lease"])
        self.assertTrue(state["stop_all_attempted"])

    def test_failed_enumeration_still_releases_lockspaces_and_retains_its_error(self):
        result, state = self.shutdown({"data": {"kind": "sanlock", "lease": True, "mapping": True}},
                                      enumeration_error=17, stop_all_error=19)
        self.assertEqual(result.returncode, 17, result.stderr)
        self.assertTrue(state["stop_all_attempted"])

    def test_one_vg_failure_does_not_skip_later_vgs_or_native_stop_all(self):
        groups = {name: {"kind": "sanlock", "lease": True, "mapping": True} for name in ("first", "second")}
        result, state = self.shutdown(groups, vg_errors={"first": 5})
        self.assertEqual(result.returncode, 5, result.stderr)
        self.assertTrue(state["groups"]["first"]["mapping"])
        self.assertFalse(state["groups"]["second"]["mapping"])
        self.assertTrue(state["stop_all_attempted"])
        self.assertTrue(all(not group["lease"] for group in state["groups"].values()))

    def test_native_stop_all_failure_is_reported(self):
        result, state = self.shutdown({}, stop_all_error=19)
        self.assertEqual(result.returncode, 19, result.stderr)
        self.assertTrue(state["stop_all_attempted"])

    def test_invalid_native_vg_is_not_interpreted_as_options_or_shell(self):
        for name in ("--help", "bad;exit", "$(exit 0)", ".", "..", "a" * 128):
            with self.subTest(name=name):
                groups = {name: {"kind": "sanlock", "lease": True, "mapping": True},
                          "valid": {"kind": "sanlock", "lease": True, "mapping": True}}
                result, state = self.shutdown(groups)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(state["groups"][name]["mapping"])
                self.assertFalse(state["groups"]["valid"]["mapping"])
                self.assertTrue(state["stop_all_attempted"])


class NFSLockspaceShutdownTests(unittest.TestCase):
    def stop(self, lockspaces, arguments=(), running=True):
        # Model the daemon's pending resource queue and asynchronous host-lease removal, not NFS.
        # Advancing a virtual clock keeps the packaged command's full drain deadline deterministic.
        layer = ROOT / "image/mkosi.images/nex-cluster/mkosi.extra"
        drop = layer / "usr/lib/systemd/system/sanlock.service.d/10-nex-layer.conf"
        commands = [shlex.split(line.partition("=")[2]) for line in drop.read_text().splitlines()
                    if line.startswith("ExecStop=")]
        self.assertEqual(len(commands), 1, "stopping sanlock must leave Core's lockspaces")
        command = [sys.executable if part == "/usr/bin/python3" else
                   str(layer / part.lstrip("/")) if part.startswith("/usr/lib/nex/") else part
                   for part in commands[0]] + list(arguments)
        with tempfile.TemporaryDirectory(prefix="nex-sanlock-stop-") as directory:
            base = Path(directory)
            state = base / "state.json"
            state.write_text(json.dumps({"spaces": lockspaces, "clock": 0, "events": [], "running": running}))
            (base / "sanlock.py").write_text("""
import atexit, errno, json, os, signal, time
from pathlib import Path
path = Path(os.environ["NEX_SANLOCK_TEST_STATE"])
# A drain takes hundreds of virtual steps; writing each one to a busy disk can outlast the real timeout.
state = json.loads(path.read_text())
atexit.register(lambda: path.write_text(json.dumps(state)))
class SanlockException(Exception):
    pass
def monotonic():
    return state["clock"]
def sleep(seconds):
    state["clock"] += seconds
    for space in state["spaces"]:
        if space.get("release_at", float("inf")) <= state["clock"]:
            space["release_pending"] = False
        if space.get("leave_at", float("inf")) <= state["clock"]:
            space["joined"] = False
time.monotonic = monotonic
time.sleep = sleep
def get_lockspaces():
    if not state["running"]:
        raise SanlockException(errno.ECONNREFUSED, "Sanlock get lockspaces failure", os.strerror(errno.ECONNREFUSED))
    return [{"lockspace": s["name"].encode(), "host_id": s["host_id"], "path": s["path"], "offset": 0, "flags": 0}
            for s in state["spaces"] if s["joined"]]
def find(state, lockspace, host_id, lease_path, offset):
    return next(s for s in state["spaces"]
                if (s["name"].encode(), s["host_id"], s["path"], 0) == (lockspace, host_id, lease_path, offset))
def rem_lockspace(lockspace, host_id, lease_path, offset=0, wait=True, unused=False):
    space = find(state, lockspace, host_id, lease_path, offset)
    space["calls"] = space.get("calls", 0) + 1
    state["events"].append(["remove", space["name"], state["clock"]])
    code = space.get("error", 0)
    if not code and unused and (space["holder"] or space.get("release_pending")):
        code = errno.EBUSY
    if not code and "leave_at" in space:
        code = errno.EINPROGRESS
    if code:
        raise SanlockException(code, "Sanlock lockspace remove failure", os.strerror(code))
    if space["holder"]:
        if space.get("holder_pid"):
            os.kill(space["holder_pid"], signal.SIGTERM)
        space["holder"] = False
        space["holder_killed"] = True
    space["leave_at"] = state["clock"] + space.get("leave_delay", 0.4)
    if wait:
        sleep(space.get("leave_delay", 0.4))
def inq_lockspace(lockspace, host_id, lease_path, offset=0, wait=False):
    space = find(state, lockspace, host_id, lease_path, offset)
    space["inquiries"] = space.get("inquiries", 0) + 1
    if wait and "leave_at" in space:
        sleep(max(0, space["leave_at"] - state["clock"]))
        space = find(state, lockspace, host_id, lease_path, offset)
    return False if not space["joined"] else None if "leave_at" in space else True
""")
            environment = {**os.environ, "PYTHONPATH": str(base), "NEX_SANLOCK_TEST_STATE": str(state)}
            result = subprocess.run(command, env=environment, capture_output=True, text=True, timeout=10)
            observed = json.loads(state.read_text())
            observed["spaces"] = {space["name"]: space for space in observed["spaces"]}
            return result, observed

    @staticmethod
    def lockspace(name, path, holder=False, **extra):
        return {"name": name, "host_id": 3, "path": path, "joined": True, "holder": holder, **extra}

    def test_repository_lockspaces_are_left_and_lvm_lockspaces_are_not_touched(self):
        result, state = self.stop([
            self.lockspace("repo-a", "/var/lib/nex/storage/repo-a/.nex-sanlock/lockspace"),
            self.lockspace("lvm_shared", "/dev/mapper/shared-lvmlock", holder=True),
            self.lockspace("repo-b", "/var/lib/nex/storage/repo-b/.nex-sanlock/lockspace-nex0123456789abcdef"),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        spaces = state["spaces"]
        self.assertFalse(spaces["repo-a"]["joined"] or spaces["repo-b"]["joined"])
        self.assertTrue(spaces["lvm_shared"]["joined"] and spaces["lvm_shared"]["holder"],
                        "lvmlockd's lockspace belongs to lvmlocks.service")

    def test_exited_holders_pending_release_is_retried_until_repository_is_drained(self):
        result, state = self.stop([
            self.lockspace("releasing", "/var/lib/nex/storage/releasing/.nex-sanlock/lockspace",
                           release_pending=True, release_at=5),
            self.lockspace("idle", "/var/lib/nex/storage/idle/.nex-sanlock/lockspace"),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        spaces = state["spaces"]
        self.assertFalse(spaces["releasing"]["joined"] or spaces["releasing"]["release_pending"])
        self.assertFalse(spaces["idle"]["joined"])
        self.assertGreater(spaces["releasing"]["calls"], 1)
        self.assertGreater(spaces["releasing"]["inquiries"], 1, "an accepted remove is not a drained lease")
        self.assertIn(["remove", "idle", 0], state["events"], "busy repositories must not block later ones")

    def test_a_live_persistent_holder_is_never_killed_and_all_repositories_share_a_deadline(self):
        holder = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
        try:
            result, state = self.stop([
                self.lockspace("running", "/var/lib/nex/storage/running/.nex-sanlock/lockspace",
                               holder=True, holder_pid=holder.pid),
                self.lockspace("also-running", "/var/lib/nex/storage/also-running/.nex-sanlock/lockspace",
                               holder=True),
                self.lockspace("idle", "/var/lib/nex/storage/idle/.nex-sanlock/lockspace"),
            ])
            self.assertIsNone(holder.poll(), "a live lease holder was killed")
            self.assertEqual(result.returncode, 2, "a held lease is exit status 2")
            self.assertIn("running/.nex-sanlock/lockspace: still busy", result.stderr)
            self.assertIn("also-running/.nex-sanlock/lockspace: still busy", result.stderr)
            spaces = state["spaces"]
            self.assertTrue(spaces["running"]["joined"] and spaces["running"]["holder"])
            self.assertTrue(spaces["also-running"]["joined"] and spaces["also-running"]["holder"])
            self.assertFalse(spaces["idle"]["joined"])
            self.assertGreater(state["clock"], 0)
            self.assertLessEqual(state["clock"], 60, "each repository must not get its own drain budget")
        finally:
            if holder.poll() is None:
                holder.terminate()
            holder.wait(timeout=10)

    def test_nonbusy_error_is_reported_once_without_skipping_other_repositories(self):
        result, state = self.stop([
            self.lockspace("broken", "/var/lib/nex/storage/broken/.nex-sanlock/lockspace", error=5),
            self.lockspace("releasing", "/var/lib/nex/storage/releasing/.nex-sanlock/lockspace",
                           release_pending=True, release_at=1),
            self.lockspace("idle", "/var/lib/nex/storage/idle/.nex-sanlock/lockspace"),
        ])
        self.assertEqual(result.returncode, 1, "a sanlock error is not a held lease")
        self.assertIn("broken/.nex-sanlock/lockspace", result.stderr)
        self.assertIn("Input/output error", result.stderr)
        self.assertEqual(len(result.stderr.splitlines()), 1)
        spaces = state["spaces"]
        self.assertEqual(spaces["broken"]["calls"], 1)
        self.assertTrue(spaces["broken"]["joined"])
        self.assertFalse(spaces["releasing"]["joined"] or spaces["idle"]["joined"])

    def test_unfinished_host_lease_release_is_a_bounded_failure_not_success(self):
        result, state = self.stop([
            self.lockspace("slow", "/var/lib/nex/storage/slow/.nex-sanlock/lockspace", leave_delay=120),
            self.lockspace("idle", "/var/lib/nex/storage/idle/.nex-sanlock/lockspace"),
        ])
        self.assertEqual(result.returncode, 2)
        self.assertIn("slow/.nex-sanlock/lockspace: release still pending", result.stderr)
        self.assertTrue(state["spaces"]["slow"]["joined"])
        self.assertFalse(state["spaces"]["idle"]["joined"])
        self.assertEqual(state["spaces"]["slow"]["calls"], 1)
        self.assertLessEqual(state["clock"], 60)

    # A storage detach leaves only the detached repository's lockspaces, within its own deadline.
    def test_root_leaves_only_that_repositorys_lockspaces(self):
        result, state = self.stop([
            self.lockspace("repo-a", "/var/lib/nex/storage/repo-a/.nex-sanlock/lockspace"),
            self.lockspace("repo-a-sub", "/var/lib/nex/storage/repo-a/vms/.nex-sanlock/lockspace-nex0123"),
            self.lockspace("repo-ab", "/var/lib/nex/storage/repo-ab/.nex-sanlock/lockspace"),
        ], ["--root", "/var/lib/nex/storage/repo-a", "--timeout", "30"])
        self.assertEqual(result.returncode, 0, result.stderr)
        spaces = state["spaces"]
        self.assertFalse(spaces["repo-a"]["joined"] or spaces["repo-a-sub"]["joined"])
        self.assertTrue(spaces["repo-ab"]["joined"], "another repository's lockspace was left")
        self.assertNotIn("calls", spaces["repo-ab"])

    def test_root_with_a_held_lease_exits_two_at_its_own_deadline(self):
        result, state = self.stop([
            self.lockspace("repo-a", "/var/lib/nex/storage/repo-a/.nex-sanlock/lockspace", holder=True),
        ], ["--root", "/var/lib/nex/storage/repo-a", "--timeout", "5"])
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("still busy after 5 seconds", result.stderr)
        self.assertTrue(state["spaces"]["repo-a"]["joined"] and state["spaces"]["repo-a"]["holder"])
        self.assertLessEqual(state["clock"], 5.5)

    def test_sanlock_not_running_has_nothing_to_leave(self):
        result, _ = self.stop([], ["--root", "/var/lib/nex/storage/repo-a"], running=False)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
