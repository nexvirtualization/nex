# SPDX-License-Identifier: AGPL-3.0-only
"""Image composition: layer package sets, the denylist, and what layer-finalize lets into a layer."""
import importlib.machinery
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
loader = importlib.machinery.SourceFileLoader("layer_finalize", str(ROOT / "scripts/layer-finalize.py"))
spec = importlib.util.spec_from_loader(loader.name, loader)
assert spec
lf = importlib.util.module_from_spec(spec)
loader.exec_module(lf)

release_loader = importlib.machinery.SourceFileLoader("image_release", str(ROOT / "image/release.py"))
release_spec = importlib.util.spec_from_loader(release_loader.name, release_loader)
assert release_spec
image_release = importlib.util.module_from_spec(release_spec)
release_loader.exec_module(image_release)

IMAGE = ROOT / "image"
LAYERS = sorted(p.name for p in (IMAGE / "mkosi.images").iterdir() if (p / "layer.json").is_file())


def package_names(path):
    out = []
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.append(line.split()[0])
    return out


class Tree:
    """A throwaway base tree and layer tree."""

    def __init__(self, test):
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name, "base")
        self.layer = Path(self.tmp.name, "layer")
        self.base.mkdir()
        self.layer.mkdir()

    def put(self, root, rel, text="x\n", mode=None):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        if mode:
            p.chmod(mode)
        return p

    def finalize(self, **spec):
        spec = {"name": "nex-test", **spec}
        return lf.finalize(self.layer, self.base, spec, "20261001.1", 1790000000, None)


class CompositionTest(unittest.TestCase):
    def test_layers_exist_and_specs_are_consistent(self):
        self.assertEqual(LAYERS, ["nex-cluster", "nex-gpu-reset"])
        for name in LAYERS:
            spec = json.loads((IMAGE / "mkosi.images" / name / "layer.json").read_text())
            self.assertEqual(spec["name"], name)
            self.assertTrue(lf.NAME.match(name))
            self.assertFalse(set(spec["units_enable"]) & set(spec["units_never_enable"]), name)

    def test_layer_packages_are_disjoint_from_base_and_each_other(self):
        base = set(package_names(IMAGE / "base.packages"))
        seen = {}
        for name in LAYERS:
            pkgs = set(package_names(IMAGE / "mkosi.images" / name / "layer.packages"))
            self.assertTrue(pkgs, name)
            self.assertFalse(pkgs & base, f"{name} repeats base packages {sorted(pkgs & base)}")
            for other, theirs in seen.items():
                self.assertFalse(pkgs & theirs, f"{name} and {other} share {sorted(pkgs & theirs)}")
            seen[name] = pkgs

    def test_denylist_never_reaches_base_or_layers(self):
        deny = set(package_names(IMAGE / "denylist.txt"))
        self.assertTrue(deny)
        every = set(package_names(IMAGE / "base.packages"))
        for name in LAYERS:
            every |= set(package_names(IMAGE / "mkosi.images" / name / "layer.packages"))
        self.assertFalse(every & deny, sorted(every & deny))

    def test_zfs_is_built_into_base_without_build_tooling(self):
        pkgs = set(package_names(IMAGE / "base.packages"))
        self.assertTrue({"zfsutils-linux", "zfs-zed", "nex-zfs-modules"} <= pkgs)
        self.assertFalse({"zfs-dkms", "dkms", "build-essential", "gcc"} & pkgs)
        # Boot units are enabled by static links under /usr, so a host upgraded in place gets them too.
        for unit in ("zfs-import-scan.service", "zfs-share.service"):
            self.assertEqual(os.readlink(IMAGE / "mkosi.extra/etc/systemd/system" / unit), "/dev/null")
        hostid_unit = IMAGE / "mkosi.extra/usr/lib/systemd/system/nex-zfs-hostid.service"
        hostid_text = hostid_unit.read_text()
        self.assertIn("ConditionPathExists=!/etc/hostid", hostid_text)
        self.assertIn("DefaultDependencies=no", hostid_text)
        self.assertIn("Before=zfs-load-module.service zfs-import-cache.service zfs-import.target", hostid_text)
        self.assertIn("ExecStart=/usr/sbin/zgenhostid", hostid_text)
        hostid_link = IMAGE / "mkosi.extra/usr/lib/systemd/system/sysinit.target.wants/nex-zfs-hostid.service"
        self.assertTrue(hostid_link.is_symlink())
        self.assertEqual(os.readlink(hostid_link), "../nex-zfs-hostid.service")
        postinst = (IMAGE / "mkosi.postinst.chroot").read_text()
        for unit in ("zfs-load-module.service", "zfs-import-cache.service", "zfs-mount.service", "zfs-zed.service", "zfs.target"):
            self.assertIn(f"../{unit}", postinst)

    @unittest.skipIf(os.name == "nt", "image symlinks require a POSIX checkout")
    def test_zfs_pools_are_scrubbed_and_trimmed_every_month(self):
        # Debian starts both scripts from cron, which the image does not have.
        self.assertNotIn("cron", package_names(IMAGE / "packages.lock"))
        helper = IMAGE / "mkosi.extra/usr/libexec/nex/zfs-maintain"
        self.assertTrue(helper.is_file())
        self.assertTrue(os.stat(helper).st_mode & 0o111)
        build_sh = (IMAGE / "build.sh").read_text()
        source_links = build_sh.split("<<'SOURCE_LINKS'\n", 1)[1].split("\nSOURCE_LINKS\n", 1)[0].splitlines()
        units = IMAGE / "mkosi.extra/usr/lib/systemd/system"
        hardening = (
            "NoNewPrivileges",
            "PrivateNetwork",
            "PrivateTmp",
            "ProtectHome",
            "ProtectControlGroups",
            "ProtectClock",
            "ProtectKernelLogs",
            "ProtectHostname",
            "RestrictSUIDSGID",
            "RestrictNamespaces",
        )
        for job, days, persistent in (("scrub", "08..14", True), ("trim", "01..07", False)):
            with self.subTest(job=job):
                # A link under /usr reaches a host that updates; presets only run on a fresh install.
                link = units / f"timers.target.wants/nex-zfs-{job}.timer"
                self.assertEqual(os.readlink(link), f"../nex-zfs-{job}.timer")
                self.assertIn(
                    f"mkosi.extra/usr/lib/systemd/system/timers.target.wants/nex-zfs-{job}.timer ../nex-zfs-{job}.timer",
                    source_links,
                )
                timer = lf.parse_unit(units / f"nex-zfs-{job}.timer", [])
                self.assertEqual(timer[("Timer", "OnCalendar")], ["Sun", f"*-*-{days}", "00:24:00"])
                self.assertEqual(timer[("Timer", "RandomizedDelaySec")], ["1h"])
                if persistent:
                    self.assertEqual(timer[("Timer", "Persistent")], ["true"])
                else:
                    self.assertNotIn(("Timer", "Persistent"), timer)
                service = lf.parse_unit(units / f"nex-zfs-{job}.service", [])
                self.assertEqual(service[("Service", "ExecStart")], ["/usr/libexec/nex/zfs-maintain", job])
                for directive in hardening:
                    self.assertEqual(service[("Service", directive)], ["yes"], directive)

    @unittest.skipIf(os.name == "nt", "POSIX shell helper test")
    def test_zfs_maintain_serializes_scrub_and_trim_safely(self):
        helper = IMAGE / "mkosi.extra/usr/libexec/nex/zfs-maintain"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bindir = root / "bin"
            bindir.mkdir()
            sysfs = root / "zfs-sysfs"
            sysfs.mkdir()
            state_path = root / "state.json"
            log_path = root / "calls.jsonl"

            zpool_stub = bindir / "zpool"
            zpool_stub.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "state = json.loads(open(os.environ['STUB_STATE']).read())\n"
                "args = sys.argv[1:]\n"
                "with open(os.environ['STUB_LOG'], 'a') as f:\n"
                "    f.write(json.dumps(['zpool'] + args) + '\\n')\n"
                "if args == ['list', '-H', '-o', 'health,name']:\n"
                "    for health, name in state['pools']:\n"
                "        print(f'{health}\\t{name}')\n"
                "    sys.exit(0)\n"
                "if args[:4] == ['list', '-H', '-v', '-P']:\n"
                "    assert args[4] == '--', args\n"
                "    for line in state.get('vdevs', {}).get(args[5], []):\n"
                "        print(line)\n"
                "    sys.exit(0)\n"
                "if args[:5] == ['get', '-H', '-o', 'value', '--']:\n"
                "    print(state.get('zpool_props', {}).get(args[6], {}).get(args[5], 'off'))\n"
                "    sys.exit(0)\n"
                "if args[:1] == ['status']:\n"
                "    idx = 2 if args[1:2] == ['-t'] else 1\n"
                "    assert args[idx] == '--', args\n"
                "    print(state.get('status', {}).get(args[idx + 1], '  pool: ' + args[idx + 1] + '\\n state: ONLINE'))\n"
                "    sys.exit(0)\n"
                "if args[:3] in (['scrub', '-w', '--'], ['trim', '-w', '--']):\n"
                "    pool = args[3]\n"
                "    if pool in state.get('fail', []):\n"
                "        print(f'failed {args[0]} {pool}', file=sys.stderr)\n"
                "        sys.exit(1)\n"
                "    sys.exit(0)\n"
                "sys.exit(f'unexpected zpool args: {args}')\n"
            )
            zpool_stub.chmod(0o755)

            zfs_stub = bindir / "zfs"
            zfs_stub.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "state = json.loads(open(os.environ['STUB_STATE']).read())\n"
                "args = sys.argv[1:]\n"
                "with open(os.environ['STUB_LOG'], 'a') as f:\n"
                "    f.write(json.dumps(['zfs'] + args) + '\\n')\n"
                "assert args[:5] == ['get', '-H', '-o', 'value', '--'], args\n"
                "print(state.get('zfs_props', {}).get(args[6], {}).get(args[5], '-'))\n"
            )
            zfs_stub.chmod(0o755)

            lsblk_stub = bindir / "lsblk"
            lsblk_stub.write_text(
                "#!/usr/bin/env python3\n"
                "import json, os, sys\n"
                "state = json.loads(open(os.environ['STUB_STATE']).read())\n"
                "args = sys.argv[1:]\n"
                "assert args[:2] == ['-dn', '-o'] and args[3] == '--', args\n"
                "col, dev = args[2], args[4]\n"
                "if col == 'TRAN':\n"
                "    print(state.get('tran', {}).get(dev, ''))\n"
                "elif col == 'PKNAME':\n"
                "    print(state.get('pkname', {}).get(dev, ''))\n"
                "else:\n"
                "    sys.exit(f'unexpected lsblk args: {args}')\n"
            )
            lsblk_stub.chmod(0o755)

            def run_helper(args, state, sysfs_dir=sysfs):
                state_path.write_text(json.dumps(state))
                if log_path.exists():
                    log_path.unlink()
                env = {
                    "PATH": f"{bindir}:{os.environ['PATH']}",
                    "NEX_ZFS_SYSFS": str(sysfs_dir),
                    "STUB_STATE": str(state_path),
                    "STUB_LOG": str(log_path),
                }
                res = subprocess.run([str(helper)] + args, env=env, capture_output=True, text=True)
                calls = [json.loads(line) for line in log_path.read_text().splitlines()] if log_path.exists() else []
                return res, calls

            # Missing ZFS sysfs exits 0 without invoking zpool.
            res, calls = run_helper(["scrub"], {"pools": [["ONLINE", "alpha"]]}, sysfs_dir=root / "absent")
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(calls, [])

            # Invalid action exits 2.
            res, _ = run_helper(["bogus"], {"pools": []})
            self.assertEqual(res.returncode, 2)

            # Multi-pool scrub: sequential -w, skips degraded/opt-out/active, continues after a pool error.
            scrub_state = {
                "pools": [
                    ["ONLINE", "alpha"],
                    ["DEGRADED", "degraded"],
                    ["ONLINE", "optout-disable"],
                    ["ONLINE", "optout-off"],
                    ["ONLINE", "active-scrub"],
                    ["ONLINE", "active-resilver"],
                    ["ONLINE", "failpool"],
                    ["ONLINE", "omega"],
                ],
                "zfs_props": {
                    "optout-disable": {"org.debian:periodic-scrub": "disable"},
                    "optout-off": {"org.debian:periodic-scrub": "off"},
                },
                "status": {
                    "active-scrub": "  scan: scrub in progress since Sun Dec 13 00:24:00 2026",
                    "active-resilver": "  scan: resilver in progress since Sun Dec 13 00:24:00 2026",
                },
                "fail": ["failpool"],
            }
            res, calls = run_helper(["scrub"], scrub_state)
            self.assertEqual(res.returncode, 1)
            scrub_calls = [c for c in calls if c[:2] == ["zpool", "scrub"]]
            self.assertEqual(
                scrub_calls,
                [
                    ["zpool", "scrub", "-w", "--", "alpha"],
                    ["zpool", "scrub", "-w", "--", "failpool"],
                    ["zpool", "scrub", "-w", "--", "omega"],
                ],
            )

            scrub_state["fail"] = []
            res, calls = run_helper(["scrub"], scrub_state)
            self.assertEqual(res.returncode, 0, res.stderr)

            # Multi-pool trim: sequential -w on all-NVMe pools (whole disk or partition), skips mixed/SATA/autotrim/active.
            trim_state = {
                "pools": [
                    ["ONLINE", "nvme-whole"],
                    ["ONLINE", "nvme-part"],
                    ["ONLINE", "mixed"],
                    ["ONLINE", "sata-default"],
                    ["ONLINE", "sata-enabled"],
                    ["ONLINE", "nvme-disabled"],
                    ["ONLINE", "nvme-autotrim"],
                    ["ONLINE", "nvme-scrubbing"],
                    ["ONLINE", "nvme-resilvering"],
                    ["ONLINE", "nvme-trimming"],
                    ["DEGRADED", "nvme-degraded"],
                    ["ONLINE", "nvme-fail"],
                    ["ONLINE", "nvme-last"],
                ],
                "vdevs": {
                    "nvme-whole": ["nvme-whole\t100G", "\t/dev/nvme0n1\t100G"],
                    "nvme-part": [
                        "nvme-part\t100G",
                        "\tmirror-0\t100G",
                        "\t/dev/disk/by-id/nvme-a-part1\t-",
                        "\t/dev/disk/by-id/nvme-b-part1\t-",
                    ],
                    "mixed": ["mixed\t100G", "\tmirror-0\t100G", "\t/dev/nvme0n1\t-", "\t/dev/sda\t-"],
                    "sata-default": ["sata-default\t100G", "\t/dev/sdb\t100G"],
                    "sata-enabled": ["sata-enabled\t100G", "\t/dev/sdc\t100G"],
                    "nvme-disabled": ["nvme-disabled\t100G", "\t/dev/nvme0n1\t100G"],
                    "nvme-autotrim": ["nvme-autotrim\t100G", "\t/dev/nvme0n1\t100G"],
                    "nvme-scrubbing": ["nvme-scrubbing\t100G", "\t/dev/nvme0n1\t100G"],
                    "nvme-resilvering": ["nvme-resilvering\t100G", "\t/dev/nvme0n1\t100G"],
                    "nvme-trimming": ["nvme-trimming\t100G", "\t/dev/nvme0n1\t100G"],
                    "nvme-degraded": ["nvme-degraded\t100G", "\t/dev/nvme0n1\t100G"],
                    "nvme-fail": ["nvme-fail\t100G", "\t/dev/nvme0n1\t100G"],
                    "nvme-last": ["nvme-last\t100G", "\t/dev/nvme0n1\t100G"],
                },
                "tran": {
                    "/dev/nvme0n1": "nvme",
                    "/dev/nvme1n1": "nvme",
                    "/dev/nvme2n1": "nvme",
                    "/dev/sda": "sata",
                    "/dev/sdb": "sata",
                    "/dev/sdc": "sata",
                },
                "pkname": {
                    "/dev/disk/by-id/nvme-a-part1": "nvme1n1",
                    "/dev/disk/by-id/nvme-b-part1": "nvme2n1",
                },
                "zpool_props": {
                    "nvme-autotrim": {"autotrim": "on"},
                },
                "zfs_props": {
                    "sata-enabled": {"org.debian:periodic-trim": "enable"},
                    "nvme-disabled": {"org.debian:periodic-trim": "disable"},
                },
                "status": {
                    "nvme-scrubbing": "  scan: scrub in progress since Sun Dec 06 00:24:00 2026",
                    "nvme-resilvering": "  scan: resilver in progress since Sun Dec 06 00:24:00 2026",
                    "nvme-trimming": "  /dev/nvme0n1  ONLINE  0  0  0  (trimming)",
                },
                "fail": ["nvme-fail"],
            }
            res, calls = run_helper(["trim"], trim_state)
            self.assertEqual(res.returncode, 1)
            trim_calls = [c for c in calls if c[:2] == ["zpool", "trim"]]
            self.assertEqual(
                trim_calls,
                [
                    ["zpool", "trim", "-w", "--", "nvme-whole"],
                    ["zpool", "trim", "-w", "--", "nvme-part"],
                    ["zpool", "trim", "-w", "--", "sata-enabled"],
                    ["zpool", "trim", "-w", "--", "nvme-fail"],
                    ["zpool", "trim", "-w", "--", "nvme-last"],
                ],
            )

            trim_state["fail"] = []
            res, calls = run_helper(["trim"], trim_state)
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_zfs_pools_mount_before_the_services_that_use_them(self):
        # Built-in ZFS keeps Before=local-fs.target and also orders ahead of libvirtd and Core.
        stock = "[Unit]\nDefaultDependencies=no\nBefore=local-fs.target\nBefore=umount.target\n"
        for name in ("zfs-mount.service", "zfs-mount@.service"):
            with tempfile.TemporaryDirectory() as tmp:
                unit = Path(tmp, name)
                unit.write_text(stock)
                drop = IMAGE / "mkosi.extra/usr/lib/systemd/system" / f"{name}.d/10-nex-zfs.conf"
                before = set(lf.parse_unit(unit, [drop])[("Unit", "Before")])
            self.assertTrue({"libvirtd.service", "nex-core-local.service"} <= before, name)

    def test_cluster_layer_lvm_unit_reset_drop_ins_are_what_the_finalizer_needs(self):
        # Debian's lvm2 and dmeventd units order before local-fs-pre.target or are wanted by sysinit.target; the
        # shipped drop-ins must make the nex-cluster layer pass, or the layer cannot be built at all.
        stock = {
            "blk-availability.service": "[Unit]\nBefore=shutdown.target\nDefaultDependencies=no\n[Install]\nWantedBy=sysinit.target\n",
            "dm-event.service": "[Unit]\nRequires=dm-event.socket\nBefore=local-fs-pre.target shutdown.target\nDefaultDependencies=no\n",
            "lvm2-lvmpolld.socket": "[Unit]\nDefaultDependencies=no\n[Socket]\nListenStream=/run/lvm/lvmpolld.socket\n[Install]\nWantedBy=sysinit.target\n",
            "lvm2-monitor.service": "[Unit]\nRequires=dm-event.socket\nBefore=local-fs-pre.target shutdown.target\nDefaultDependencies=no\n"
                                    "[Install]\nWantedBy=sysinit.target\n",
        }
        t = Tree(self)
        for name, text in stock.items():
            t.put(t.layer, f"usr/lib/systemd/system/{name}", text)
        with self.assertRaisesRegex(lf.Failure, "local-fs-pre.target"):
            t.finalize()
        extra = IMAGE / "mkosi.images/nex-cluster/mkosi.extra/usr/lib/systemd/system"
        for name in stock:
            drop = f"usr/lib/systemd/system/{name}.d/10-nex-layer.conf"
            t.put(t.layer, drop, (extra / f"{name}.d/10-nex-layer.conf").read_text())
        t.finalize()

    def test_cluster_shutdown_releases_guests_and_lockspaces_before_watchdog_and_layer(self):
        # Model the Debian units' lifetime rules, including the inactive early-boot targets:
        # only services actually started by Core or their Wants can participate in shutdown.
        repository = "var-lib-nex-storage-repository.mount"
        stock = {
            "wdmd.service": "[Unit]\n",
            "sanlock.service": "[Unit]\nWants=wdmd.service\n",
            "lvmlockd.service": "[Unit]\n",
            "lvmlocks.service": "[Unit]\nAfter=lvmlockd.service sanlock.service dlm.service\n"
                                "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                                "ExecStart=/usr/sbin/lvm vgchange --lock-start --lock-opt auto\n"
                                "ExecStop=/usr/sbin/lvmlockctl --stop-lockspaces --wait 1\n",
            "blk-availability.service": "[Unit]\nBefore=shutdown.target\n"
                                        "After=open-iscsi.service iscsid.service\nDefaultDependencies=no\n"
                                        "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                                        "[Install]\nWantedBy=sysinit.target\n",
            "systemd-sysext.service": "[Unit]\n[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                                     "ExecStart=systemd-sysext refresh\nExecStop=systemd-sysext unmerge\n",
            "libvirtd.service": "[Unit]\nAfter=iscsid.service remote-fs.target\n",
            "libvirt-guests.service": "[Unit]\n",
            "nex-core-local.service": "[Unit]\nAfter=libvirtd.service\n",
            "open-iscsi.service": "[Unit]\nAfter=iscsid.service\n",
            "iscsid.service": "[Unit]\n",
            "remote-fs.target": "[Unit]\n",
            # Core's NFS repository unit with the ordering systemd adds to every network mount.
            repository: "[Unit]\nAfter=network-online.target network.target remote-fs-pre.target\n"
                        "Before=libvirtd.service remote-fs.target\n",
        }
        tree = Tree(self)
        units = {}
        extra = IMAGE / "mkosi.images/nex-cluster/mkosi.extra/usr/lib/systemd/system"
        for name, text in stock.items():
            unit = tree.layer / "usr/lib/systemd/system" / name
            tree.put(tree.layer, unit.relative_to(tree.layer), text)
            drop = extra / f"{name}.d/10-nex-layer.conf"
            units[name] = lf.parse_unit(unit, [drop] if drop.exists() else [])
        consumers = ("libvirt-guests.service", "libvirtd.service", "nex-core-local.service")
        common = {"wdmd.service", "sanlock.service", "libvirtd.service", "libvirt-guests.service",
                  "nex-core-local.service", "remote-fs.target", repository}
        # A cluster with shared LVM on iSCSI, and one whose only leases are on an NFS repository.
        for shape, started in {"shared LVM": common | {"lvmlockd.service", "open-iscsi.service", "iscsid.service"},
                               "NFS leases only": set(common)}.items():
            pending = list(started)
            while pending:
                for wanted in units[pending.pop()].get(("Unit", "Wants"), []):
                    if wanted not in started:
                        started.add(wanted)
                        pending.append(wanted)
            active = {name for name in started
                      if units[name].get(("Service", "Type")) != ["oneshot"]
                      or units[name].get(("Service", "RemainAfterExit")) == ["yes"]}
            after = {name: set(units[name].get(("Unit", "After"), [])) & active for name in active}
            for name in active:
                for later in set(units[name].get(("Unit", "Before"), [])) & active:
                    after[later].add(name)

            def dependencies(name, after=after):
                found, pending = set(), list(after[name])
                while pending:
                    item = pending.pop()
                    if item not in found:
                        found.add(item)
                        pending.extend(after[item])
                return found

            for name in active:
                self.assertNotIn(name, dependencies(name), f"{shape}: shutdown ordering cycle")
            pairs = [(consumer, "sanlock.service") for consumer in consumers]
            pairs += [("sanlock.service", "wdmd.service"), ("sanlock.service", repository)]
            if "lvmlockd.service" in started:
                self.assertTrue({"blk-availability.service", "lvmlocks.service", "systemd-sysext.service"} <= active,
                                "block deactivation, lockspace release and layer unmerge must be armed for shutdown")
                chain = ["blk-availability.service", "lvmlocks.service", "lvmlockd.service",
                         "sanlock.service", "wdmd.service", "systemd-sysext.service"]
                pairs += list(zip(chain, chain[1:]))
                pairs += [(consumer, chain[0]) for consumer in consumers]
                pairs += [("lvmlocks.service", transport) for transport in ("open-iscsi.service", "iscsid.service")]
            for first, later in pairs:
                self.assertIn(later, dependencies(first), f"{shape}: {first} must stop before {later}")

    def test_busy_commands_reach_the_metadata_core_reads(self):
        t = Tree(self)
        busy = [["zpool", "list", "-H", "-o", "name"]]
        t.finalize(busy_commands=busy, busy_units=["x.service"])
        meta = json.loads((t.layer / "usr/lib/nex/layers/nex-test.json").read_text())
        self.assertEqual(meta["busy_commands"], busy)
        for name in LAYERS:
            spec = json.loads((IMAGE / "mkosi.images" / name / "layer.json").read_text())
            self.assertEqual(lf_meta_busy(spec), spec.get("busy_commands", []), name)

    @unittest.skipIf(os.name == "nt", "image symlinks require a POSIX checkout")
    def test_disabled_image_units_are_real_dev_null_masks(self):
        masks = [
            IMAGE / "controller/mkosi.extra/etc/systemd/system/systemd-boot-random-seed.service",
            *[IMAGE / "mkosi.extra/etc/systemd/system" / name for name in (
                "boot.automount", "boot.mount", "efi.automount", "efi.mount", "libvirtd-tcp.socket",
                "systemd-boot-random-seed.service", "systemd-boot-update.service",
                "systemd-networkd-wait-online.service", "systemd-networkd.service",
                "systemd-networkd.socket", "systemd-remount-fs.service",
                "zfs-import-scan.service", "zfs-share.service",
            )],
        ]
        for mask in masks:
            with self.subTest(unit=str(mask.relative_to(IMAGE))):
                self.assertTrue(mask.is_symlink(), f"{mask.name} is not a systemd mask")
                self.assertEqual(os.readlink(mask), "/dev/null")

    @unittest.skipIf(os.name == "nt", "image symlinks require a POSIX checkout")
    def test_boot_completion_requires_the_real_boot_check_unit(self):
        units = IMAGE / "mkosi.extra/usr/lib/systemd/system"
        link = units / "boot-complete.target.requires/nex-boot-check.service"
        self.assertTrue(link.is_symlink())
        self.assertEqual(os.readlink(link), "../nex-boot-check.service")
        self.assertTrue(link.samefile(units / "nex-boot-check.service"))

    def test_tls_socket_is_disabled_by_preset_but_available_for_core_enablement(self):
        self.assertFalse(os.path.lexists(IMAGE / "mkosi.extra/etc/systemd/system/libvirtd-tls.socket"))
        preset = IMAGE / "mkosi.extra/usr/lib/systemd/system-preset/10-nex.preset"
        directives = [line.split("#", 1)[0].strip() for line in preset.read_text().splitlines()]
        self.assertIn("disable libvirtd-tls.socket", directives)


def lf_meta_busy(spec):
    """busy_commands of a shipped layer after finalizing it into an empty tree."""
    with tempfile.TemporaryDirectory() as tmp:
        base, layer = Path(tmp, "base"), Path(tmp, "layer")
        base.mkdir()
        layer.mkdir()
        lf.finalize(layer, base, {**spec, "depmod": False, "require_versions": {}}, "20261001.1", 1790000000, None)
        return json.loads((layer / "usr/lib/nex/layers" / f"{spec['name']}.json").read_text())["busy_commands"]


class BootChainTest(unittest.TestCase):
    def tree(self, tmp, missing=None):
        files = {"usr/lib/shim/shimx64.efi.signed": "shim", "usr/lib/shim/mmx64.efi.signed": "mok",
                 "usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed": "grub",
                 "usr/lib/grub/x86_64-efi/monolithic/grubx64.efi": "unsigned-grub"}
        for rel, text in files.items():
            if rel != missing:
                p = Path(tmp, "tree", rel)
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(text)
        esp = Path(tmp, "esp")
        for d in ("EFI/BOOT", "EFI/debian"):
            (esp / d).mkdir(parents=True)
        return Path(tmp, "tree"), esp

    def test_removable_path_starts_shim_which_chains_to_the_signed_grub_and_the_menu(self):
        with tempfile.TemporaryDirectory() as tmp:
            tree, esp = self.tree(tmp)
            image_release.boot_files(str(tree), str(esp))
            got = {str(p.relative_to(esp)): p.read_text() for p in esp.rglob("*") if p.is_file()}
        self.assertEqual(got, {"EFI/BOOT/BOOTX64.EFI": "shim", "EFI/BOOT/grubx64.efi": "grub", "EFI/BOOT/mmx64.efi": "mok",
                               "EFI/debian/grub.cfg": "configfile /grub/grub.cfg\n"})
        # nex-hostimage writes the menu where the hand-over looks for it.
        self.assertIn('biosCfg     = "grub/grub.cfg"', (ROOT / "internal/hostimage/grubcfg.go").read_text())

    def test_an_unsigned_loader_is_never_substituted(self):
        for missing in ("usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed", "usr/lib/shim/shimx64.efi.signed"):
            with tempfile.TemporaryDirectory() as tmp:
                tree, esp = self.tree(tmp, missing)
                with self.assertRaises(FileNotFoundError):
                    image_release.boot_files(str(tree), str(esp))


class OsReleaseStampTest(unittest.TestCase):
    """nex-update reads the compatibility record of the running image from os-release; the build must stamp all of it."""

    def stamped(self, **env):
        script = (IMAGE / "mkosi.postinst.chroot").read_text()
        start = script.index("label=")
        end = script.index("\nEOT\n", start)
        # Only the variable assignments and the os-release heredoc: the rest of the script edits the tree it runs in.
        body = script[start:end].replace("cat > /usr/lib/os-release <<EOT", "cat <<EOT") + "\nEOT\n"
        out = subprocess.run(["sh", "-c", body], env={"PATH": os.environ["PATH"], **env}, capture_output=True, text=True, check=True).stdout
        return dict(line.split("=", 1) for line in out.splitlines() if line.startswith("NEX_"))

    def test_every_compatibility_key_the_update_engine_reads_is_stamped(self):
        self.assertEqual(self.stamped(), {"NEX_STATE_FORMAT": "15", "NEX_MIN_STATE_FORMAT": "0", "NEX_MD_GENERATION": "0",
                                          "NEX_MD_FALLBACK_SAFE": "0"})
        self.assertIn("${NEX_STATE_FORMAT:-" + self.stamped()["NEX_STATE_FORMAT"] + "}",
                      (IMAGE / "build.sh").read_text())
        got = self.stamped(NEX_STATE_FORMAT="4", NEX_MIN_STATE_FORMAT="2", NEX_MD_GENERATION="5", NEX_MD_FALLBACK_SAFE="1")
        self.assertEqual(got, {"NEX_STATE_FORMAT": "4", "NEX_MIN_STATE_FORMAT": "2", "NEX_MD_GENERATION": "5",
                               "NEX_MD_FALLBACK_SAFE": "1"})


class FinalizeTest(unittest.TestCase):
    def test_etc_moves_to_factory_with_tmpfiles_rule_and_identity_is_written(self):
        t = Tree(self)
        t.put(t.layer, "etc/zfs/zed.d/zed.rc", "ZED=1\n")
        t.put(t.layer, "usr/bin/tool")
        t.put(t.layer, "usr/lib/extension-release.d/extension-release.other", "ID=debian\n")
        r = t.finalize(units_enable=["a.service"], provides=["a"])
        self.assertFalse((t.layer / "etc").exists())
        self.assertEqual((t.layer / "usr/share/factory/etc/zfs/zed.d/zed.rc").read_text(), "ZED=1\n")
        self.assertIn("C+ /etc/zfs - - - -", (t.layer / "usr/lib/tmpfiles.d/nex-test-etc.conf").read_text())
        self.assertEqual(r["etc_to_factory"], ["/etc/zfs"])
        rel = t.layer / "usr/lib/extension-release.d"
        self.assertEqual([p.name for p in rel.iterdir()], ["extension-release.nex-test"])
        self.assertEqual((rel / "extension-release.nex-test").read_text(), "ID=nex-core\nSYSEXT_LEVEL=20261001.1\n")
        meta = json.loads((t.layer / "usr/lib/nex/layers/nex-test.json").read_text())
        self.assertEqual((meta["name"], meta["requires_base"], meta["units_enable"]), ("nex-test", "20261001.1", ["a.service"]))
        self.assertEqual(os.stat(t.layer / "usr/bin/tool").st_mtime, 1790000000)

    def test_new_accounts_become_sysusers_with_their_exact_ids(self):
        t = Tree(self)
        t.put(t.base, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        t.put(t.base, "etc/group", "root:x:0:\n")
        t.put(t.layer, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\nsvcuser:x:105:107:Example service:/var/lib/example:/usr/sbin/nologin\n")
        t.put(t.layer, "etc/group", "root:x:0:\nsvcgroup:x:107:svcuser\n")
        r = t.finalize()
        text = (t.layer / "usr/lib/sysusers.d/nex-test.conf").read_text()
        self.assertIn("g svcgroup 107", text)
        self.assertIn('u svcuser 105:svcgroup "Example service" /var/lib/example', text)
        self.assertIn("m svcuser svcgroup", text)
        self.assertTrue(r["sysusers"])
        self.assertFalse((t.layer / "etc").exists())

    def test_account_id_that_differs_from_the_base_fails(self):
        t = Tree(self)
        t.put(t.base, "etc/passwd", "svc:x:100:100::/:/bin/false\n")
        t.put(t.layer, "etc/passwd", "svc:x:101:100::/:/bin/false\n")
        with self.assertRaisesRegex(lf.Failure, "uid 101 differs"):
            t.finalize()

    def test_enablement_links_are_dropped_but_real_overrides_fail(self):
        t = Tree(self)
        t.put(t.layer, "usr/lib/systemd/system/example.service", "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n")
        wants = t.layer / "etc/systemd/system/multi-user.target.wants"
        wants.mkdir(parents=True)
        (wants / "example.service").symlink_to("/usr/lib/systemd/system/example.service")
        r = t.finalize()
        self.assertFalse((t.layer / "etc").exists())
        self.assertIn("etc/systemd/system/multi-user.target.wants/example.service", r["etc_dropped"])
        t2 = Tree(self)
        t2.put(t2.layer, "etc/systemd/system/x.service", "[Service]\n")
        with self.assertRaisesRegex(lf.Failure, "etc/systemd/system"):
            t2.finalize()

    def test_unclassified_var_and_files_outside_usr_fail_unless_allowed(self):
        t = Tree(self)
        t.put(t.layer, "var/lib/example/state")
        t.put(t.layer, "usr/bin/tool")
        with self.assertRaisesRegex(lf.Failure, "var/lib/example/state"):
            t.finalize()
        t.finalize(allow_var=["var/lib/example/*"])

    def test_dpkg_state_is_exported_then_removed(self):
        t = Tree(self)
        status = "Package: libexample1\nStatus: install ok installed\nArchitecture: amd64\nVersion: 3.1\n\nPackage: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5\n"
        t.put(t.base, "var/lib/dpkg/status", "Package: bash\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5\n")
        t.put(t.layer, "var/lib/dpkg/status", status)
        t.put(t.layer, "usr/bin/tool")
        r = t.finalize()
        self.assertEqual(r["packages"], ["libexample1"])
        self.assertEqual((t.layer / "usr/share/nex/layers/nex-test.packages").read_text(), "libexample1 3.1 amd64\n")
        self.assertFalse((t.layer / "var").exists())

    def test_package_names_come_from_copyright_files_without_a_dpkg_database(self):
        t = Tree(self)
        t.put(t.layer, "usr/share/doc/zfs-zed/copyright")
        t.put(t.layer, "usr/share/doc/zfsutils-linux/copyright")
        t.put(t.layer, "usr/share/doc/stray/README")
        r = t.finalize()
        self.assertEqual(r["packages"], ["zfs-zed", "zfsutils-linux"])

    @unittest.skipUnless(shutil.which("systemd-tmpfiles"), "needs systemd-tmpfiles")
    def test_package_defaults_reach_a_shared_etc_directory_without_replacing_operator_files(self):
        # tmpfiles.d(5): a plain C rule skips the whole copy when the destination directory exists and is not empty,
        # which is what /etc/default, /etc/logrotate.d and the like are on every host. Run the real consumer.
        t = Tree(self)
        t.put(t.layer, "etc/default/zfs", "package default\n")
        t.put(t.layer, "etc/default/shared", "package version\n")
        t.put(t.layer, "etc/zfs/zed.d/zed.rc", "ZED=1\n")
        t.finalize()
        host = Path(t.tmp.name, "host")
        shutil.copytree(t.layer / "usr", host / "usr")
        t.put(host, "etc/default/other", "operator file\n")
        t.put(host, "etc/default/shared", "operator edit\n")
        subprocess.run(["systemd-tmpfiles", "--root", str(host), "--create"], check=True, capture_output=True)
        self.assertEqual((host / "etc/default/zfs").read_text(), "package default\n")
        self.assertEqual((host / "etc/default/shared").read_text(), "operator edit\n")
        self.assertEqual((host / "etc/default/other").read_text(), "operator file\n")
        self.assertEqual((host / "etc/zfs/zed.d/zed.rc").read_text(), "ZED=1\n")

    def test_host_specific_etc_files_are_not_shared_through_factory(self):
        t = Tree(self)
        t.put(t.layer, "etc/hostid", "abcd")
        t.put(t.layer, "etc/zfs/zed.d/zed.rc")
        t.finalize()
        self.assertFalse((t.layer / "usr/share/factory/etc/hostid").exists())

    def test_a_file_that_shadows_the_base_fails(self):
        t = Tree(self)
        t.put(t.base, "usr/bin/ls")
        t.put(t.layer, "usr/bin/ls")
        with self.assertRaisesRegex(lf.Failure, "usr/bin/ls"):
            t.finalize()
        t.finalize(allow_collisions=["usr/bin/ls"])

    def test_mount_units_and_early_wanted_by_fail(self):
        t = Tree(self)
        t.put(t.layer, "usr/lib/systemd/system/data.mount", "[Mount]\nWhat=x\n")
        with self.assertRaisesRegex(lf.Failure, "mount units"):
            t.finalize()
        t2 = Tree(self)
        t2.put(t2.layer, "usr/lib/systemd/system/early.service", "[Unit]\n[Install]\nWantedBy=sysinit.target\n")
        with self.assertRaisesRegex(lf.Failure, "sysinit.target"):
            t2.finalize()

    def test_units_hung_off_early_targets_by_wants_or_requires_directories_fail(self):
        for target, suffix in (("sysinit.target", "wants"), ("sysinit.target", "requires"), ("local-fs.target", "requires"),
                               ("basic.target", "requires"), ("basic.target", "upholds")):
            with self.subTest(directory=f"{target}.{suffix}"):
                t = Tree(self)
                t.put(t.layer, "usr/lib/systemd/system/early.service", "[Service]\nExecStart=/bin/true\n")
                link = t.layer / f"usr/lib/systemd/system/{target}.{suffix}/early.service"
                link.parent.mkdir(parents=True)
                link.symlink_to("../early.service")
                with self.assertRaisesRegex(lf.Failure, f"units hang off {re.escape(target)}"):
                    t.finalize()
        t = Tree(self)
        t.put(t.layer, "usr/lib/systemd/system/late.service", "[Service]\nExecStart=/bin/true\n")
        link = t.layer / "usr/lib/systemd/system/multi-user.target.requires/late.service"
        link.parent.mkdir(parents=True)
        link.symlink_to("../late.service")
        t.finalize()

    def test_modules_for_a_kernel_the_base_lacks_fail(self):
        t = Tree(self)
        t.put(t.layer, "usr/lib/modules/6.12.1/updates/x.ko")
        t.put(t.base, "usr/lib/modules/6.12.2/modules.dep")
        with self.assertRaisesRegex(lf.Failure, "base does not carry"):
            t.finalize(depmod=True)


class ReproducibilityTest(unittest.TestCase):
    PAYLOAD = [
        ("etc/zfs/zed.d/zed.rc", "ZED=1\n"),
        ("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nsvc:x:105:107::/var/lib/svc:/usr/sbin/nologin\nalso:x:106:107::/:/usr/sbin/nologin\n"),
        ("etc/group", "root:x:0:\nsvcgrp:x:107:svc,also\n"),
        ("usr/bin/tool", "#!/bin/sh\n"),
        ("usr/lib/systemd/system/svc.service", "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n"),
        ("usr/share/doc/svc/copyright", "x\n"),
        ("usr/share/doc/also/copyright", "x\n"),
    ]

    def build(self, order, mtime):
        t = Tree(self)
        t.put(t.base, "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        t.put(t.base, "etc/group", "root:x:0:\n")
        for rel, text in order:
            os.utime(t.put(t.layer, rel, text), (mtime, mtime))
        wants = t.layer / "etc/systemd/system/multi-user.target.wants"
        wants.mkdir(parents=True)
        (wants / "svc.service").symlink_to("/usr/lib/systemd/system/svc.service")
        report = t.finalize(units_enable=["svc.service"], provides=["svc"])
        return t.layer, report

    @staticmethod
    def entries(root):
        out = {}
        for base, dirs, files in os.walk(root):
            for n in dirs + files:
                p = Path(base, n)
                if p.is_symlink():
                    content = os.readlink(p)
                else:
                    content = None if p.is_dir() else p.read_bytes()
                out[str(p.relative_to(root))] = (p.is_symlink(), p.is_dir(), content, p.lstat().st_mode, int(p.lstat().st_mtime))
        return out

    def test_finalized_layer_does_not_depend_on_creation_order_or_mtimes(self):
        first, report1 = self.build(self.PAYLOAD, 1500000000)
        second, report2 = self.build(list(reversed(self.PAYLOAD)), 1700000000)
        self.assertEqual(self.entries(first), self.entries(second))
        self.assertEqual(report1, report2)
        self.assertEqual({v[4] for v in self.entries(first).values()}, {1790000000})


    def test_cluster_layer_declares_the_state_folders_and_accounts_the_packages_made_in_their_scripts(self):
        # An overlay build keeps neither the folders nor the accounts that the Debian maintainer scripts create, and a
        # layer may not ship /var. Core runs systemd-sysusers and systemd-tmpfiles after the merge, so the layer
        # declares both.
        extra = IMAGE / "mkosi.images/nex-cluster/mkosi.extra/usr/lib"
        tmpfiles = (extra / "tmpfiles.d/nex-cluster-state.conf").read_text()
        self.assertRegex(tmpfiles, r"(?m)^d /var/lib/sanlock ")
        sysusers = (extra / "sysusers.d/nex-cluster-accounts.conf").read_text()
        self.assertRegex(sysusers, r"(?m)^u sanlock 179:sanlock ")
        # The sanlock postinst also adds the account to `disk`: lvmlockd's lock volume is a root:disk 0660 device-mapper
        # node, which the sanlock daemon opens itself.
        self.assertRegex(sysusers, r"(?m)^m sanlock disk$")
        spec = json.loads((IMAGE / "mkosi.images/nex-cluster/layer.json").read_text())
        self.assertEqual(spec["allow_var"], [])


class ControllerImageTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("systemd-sysusers"), "needs systemd-sysusers")
    def test_the_controller_account_gets_fixed_ids_while_other_system_ids_are_taken_dynamically(self):
        # firstboot gives /etc/nex-controller and /var/lib/nex-controller to this account on the data disk, which outlives
        # every system image; a uid taken from whatever system id was free at build time would not survive a swap.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr/lib/sysusers.d").mkdir(parents=True)
            shutil.copy(IMAGE / "controller/mkosi.extra/usr/lib/sysusers.d/nex-controller.conf", root / "usr/lib/sysusers.d")
            (root / "etc").mkdir()
            (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/bash\nsvc:x:999:999::/:/usr/sbin/nologin\nsvc2:x:998:998::/:/usr/sbin/nologin\n")
            (root / "etc/group").write_text("root:x:0:\nsvc:x:999:\nsvc2:x:998:\n")
            subprocess.run(["systemd-sysusers", "--root", tmp, "nex-controller.conf"], check=True, capture_output=True)
            entry = next(line for line in (root / "etc/passwd").read_text().splitlines() if line.startswith("nex-controller:"))
            self.assertEqual(entry.split(":")[2:], ["280", "280", "Nex Controller", "/var/lib/nex-controller", "/usr/sbin/nologin"])
            self.assertIn("nex-controller:x:280:", (root / "etc/group").read_text())


class LayerClosureTest(unittest.TestCase):
    def status(self, tree, *packages):
        tree.put(tree.layer, "var/lib/dpkg/status", "".join(
            f"Package: {n}\nStatus: install ok installed\nVersion: {v}\nArchitecture: amd64\n\n" for n, v in packages))

    def test_a_denylisted_package_in_the_closure_fails(self):
        t = Tree(self)
        self.status(t, ("dkms", "3.0"))
        with self.assertRaisesRegex(lf.Failure, "denylisted.*dkms"):
            lf.finalize(t.layer, t.base, {"name": "nex-test"}, "1", 1790000000, None, denylist={"dkms"})

    def test_required_exact_version_is_enforced(self):
        spec = {"name": "nex-test", "require_versions": {"libexample1": "1.0-1+b2"}}
        t = Tree(self)
        self.status(t, ("libexample1", "1.0-1"))
        with self.assertRaisesRegex(lf.Failure, "libexample1"):
            lf.finalize(t.layer, t.base, spec, "1", 1790000000, None)
        t = Tree(self)
        self.status(t, ("libexample1", "1.0-1+b2"))
        lf.finalize(t.layer, t.base, spec, "1", 1790000000, None)

    def test_required_version_refuses_missing_unknown_and_rebuilt_packages(self):
        spec = {"name": "nex-test", "require_versions": {"libexample1": "1.0-1+b2"}}
        for version in (None, "-", "1.0-1+b2+nex1"):
            with self.subTest(version=version):
                t = Tree(self)
                if version is not None:
                    self.status(t, ("libexample1", version))
                with self.assertRaisesRegex(lf.Failure, "libexample1"):
                    lf.finalize(t.layer, t.base, spec, "1", 1790000000, None)


class ZfsModuleBuildTest(unittest.TestCase):
    """scripts/build-zfs-modules.sh in a copy of the tree with a fake docker: only the sources the builder is given matter."""

    def sources(self, relative_paths=False, **env):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(ROOT / "scripts/build-zfs-modules.sh", root / "scripts")
            (root / "image/zfs-builder").mkdir(parents=True)
            (root / "image/zfs-builder/Dockerfile").write_text("FROM scratch\n")
            (root / "image/zfs-signer").mkdir(parents=True)
            (root / "image/zfs-signer/Dockerfile").write_text("FROM scratch\n")
            (root / "image/snapshot").write_text("20300101T000000Z\n")
            (root / "bin").mkdir()
            fake = root / "bin/docker"
            fake.write_text(
                '#!/usr/bin/env python3\n'
                'import pathlib, shutil, sys\n'
                'if sys.argv[1] == "image":\n'
                '    sys.exit(1)\n'
                'if sys.argv[1] == "build":\n'
                '    shutil.copy(pathlib.Path(sys.argv[-1]) / "sources.list", pathlib.Path(__file__).parent / "sources.seen")\n'
                'if sys.argv[1] == "run":\n'
                '    args = sys.argv[2:]\n'
                '    mounts = {}\n'
                '    for i, arg in enumerate(args):\n'
                '        if arg == "-v":\n'
                '            source, target, *_ = args[i + 1].split(":")\n'
                '            path = pathlib.Path(source)\n'
                '            if not path.is_absolute() or not path.exists():\n'
                '                sys.exit("invalid Docker bind-mount source: " + source)\n'
                '            mounts[target] = path\n'
                '    if "--network" not in args or args[args.index("--network") + 1] != "none":\n'
                '        sys.exit("module containers must run with --network none")\n'
                '    image_tag = next((a for a in args if a.startswith("nex-zfs-")), "")\n'
                '    if "/keys/module.key" in mounts:\n'
                '        if not image_tag.startswith("nex-zfs-signer:"):\n'
                '            sys.exit("the signing step must use the minimal nex-zfs-signer image, got: " + image_tag)\n'
                '        (mounts["/out"] / "signed-module-test").write_bytes(\n'
                '            mounts["/keys/module.key"].read_bytes() + mounts["/keys/module.crt"].read_bytes())\n'
                '    elif "/stage" not in mounts or any(m.startswith("/keys") for m in mounts) or not image_tag.startswith("nex-zfs-builder:"):\n'
                '        sys.exit("the compile container must use nex-zfs-builder and not see the signing key: " + image_tag)\n'
                '    sys.stdin.buffer.read()\n')
            fake.chmod(0o755)
            (root / "module.key").write_text("key\n")
            (root / "module.crt").write_text("cert\n")
            environ = {k: v for k, v in os.environ.items() if not k.startswith("NEX_") and k != "ZFS_DKMS_VERSION"}
            environ.update(PATH=f"{root / 'bin'}:{os.environ['PATH']}",
                           NEX_MODULE_KEY="module.key" if relative_paths else str(root / "module.key"),
                           NEX_MODULE_CERT="module.crt" if relative_paths else str(root / "module.crt"), **env)
            subprocess.run(["sh", str(root / "scripts/build-zfs-modules.sh"), "--base-tree", str(root / "base"), "--kver", "6.12.0-test",
                            "--out", "out" if relative_paths else str(root / "out")],
                           cwd=root, env=environ, check=True, capture_output=True)
            return ((root / "bin/sources.seen").read_text(),
                    (root / "out/signed-module-test").read_bytes())

    def test_relative_paths_supply_the_selected_signing_material_and_output(self):
        _, material = self.sources(relative_paths=True)
        self.assertEqual(material, b"key\ncert\n")

    def test_without_a_key_nothing_is_built_and_the_dev_key_is_never_implicit(self):
        # build-layer.sh: no NEX_MODULE_KEY fails unless NEX_DEV_KEY=1 opts in; it must stop before any container runs.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "image/mkosi.images/nex-gpu-reset").mkdir(parents=True)
            shutil.copy(ROOT / "image/mkosi.images/build-layer.sh", root / "image/mkosi.images")
            (root / "image/snapshot").write_text("20300101T000000Z\n")
            base = root / "out/base/usr/lib"
            base.mkdir(parents=True)
            (base / "os-release").write_text('BUILD_ID="20261001.1"\n')
            (root / "bin").mkdir()
            fake = root / "bin/docker"
            fake.write_text("#!/bin/sh\necho docker was called >&2\nexit 99\n")
            fake.chmod(0o755)
            environ = {k: v for k, v in os.environ.items() if not k.startswith("NEX_")}
            environ.update(PATH=f"{root / 'bin'}:{os.environ['PATH']}", NEX_IMAGE_OUT=str(root / "out"))
            result = subprocess.run(["sh", str(root / "image/mkosi.images/build-layer.sh"), "nex-gpu-reset"],
                                    cwd=root, env=environ, capture_output=True, text=True)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn("NEX_MODULE_KEY", result.stderr)
            self.assertNotIn("docker was called", result.stderr)

    def test_base_image_build_requires_module_key_or_explicit_dev_key(self):
        build_sh = (IMAGE / "build.sh").read_text()
        self.assertIn('elif [ "${NEX_DEV_KEY:-0}" = 1 ] && [ "${NEX_RELEASE:-0}" != 1 ]; then', build_sh)
        self.assertIn('if [ "${NEX_RELEASE:-0}" = 1 ] && [ "${NEX_REUSE_MODULES:-0}" = 1 ]; then', build_sh)
        self.assertIn('-v "$repo/image":/nex/image:ro -v "$repo/scripts":/nex/scripts:ro', build_sh)
        self.assertNotIn('-v "$repo":/nex', build_sh)
        build_layer = (IMAGE / "mkosi.images/build-layer.sh").read_text()
        self.assertIn('-v "$repo/image":/nex/image:ro -v "$repo/scripts":/nex/scripts:ro', build_layer)
        self.assertNotIn('-v "$repo":/nex', build_layer)
        zfs_script = (ROOT / "scripts/build-zfs-modules.sh").read_text()
        self.assertIn("/out/usr/share/nex/keys/nex-module.der", zfs_script)
        self.assertIn("nex-zfs-signer:", zfs_script)
        self.assertNotIn(". /stage/meta", zfs_script)
        self.assertNotIn("source /stage/meta", zfs_script)

    def _run_build_sh(self, step, out, **env):
        with tempfile.TemporaryDirectory() as bindir:
            fake_docker = Path(bindir, "docker")
            fake_docker.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = build ]; then exit 0; fi\n'
                'echo "docker run called: $*" >&2\n'
                "exit 99\n"
            )
            fake_docker.chmod(0o755)
            fake_go = Path(bindir, "go")
            fake_go.write_text(
                "#!/bin/sh\n"
                'if [ "$1" = build ]; then\n'
                '  while [ "$#" -gt 0 ]; do\n'
                '    if [ "$1" = -o ]; then : > "$2"; exit 0; fi\n'
                "    shift\n"
                "  done\n"
                "fi\n"
                "exit 0\n"
            )
            fake_go.chmod(0o755)
            environ = {k: v for k, v in os.environ.items() if not k.startswith("NEX_")}
            environ.update(PATH=f"{bindir}:{os.environ['PATH']}", NEX_IMAGE_OUT=str(out), **env)
            return subprocess.run(["sh", str(IMAGE / "build.sh"), step], cwd=ROOT, env=environ, capture_output=True, text=True)

    @unittest.skipIf(os.name == "nt", "image symlinks require a POSIX checkout")
    def test_build_sh_base_and_release_fail_closed_without_valid_module_signing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp, "out")
            # A base without a key or NEX_DEV_KEY=1 stops before build-zfs-modules.sh / docker run.
            r = self._run_build_sh("base", out)
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("NEX_MODULE_KEY", r.stderr)
            self.assertNotIn("docker run called", r.stderr)

            # A release base refuses NEX_DEV_KEY=1 and NEX_REUSE_MODULES=1.
            r = self._run_build_sh("base", out, NEX_RELEASE="1", NEX_DEV_KEY="1")
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("NEX_MODULE_KEY", r.stderr)
            self.assertNotIn("docker run called", r.stderr)

            cert = Path(tmp, "module.crt")
            cert.write_bytes(b"fake-der-cert-bytes")
            key = Path(tmp, "module.key")
            key.write_bytes(b"fake-key-bytes")
            r = self._run_build_sh("base", out, NEX_RELEASE="1", NEX_REUSE_MODULES="1",
                                   NEX_MODULE_KEY=str(key), NEX_MODULE_CERT=str(cert))
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("NEX_REUSE_MODULES=1", r.stderr)
            self.assertNotIn("docker run called", r.stderr)

            # A standalone release step requires a readable NEX_MODULE_CERT.
            r = self._run_build_sh("release", out, NEX_RELEASE="1")
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("requires readable NEX_MODULE_CERT", r.stderr)
            self.assertNotIn("docker run called", r.stderr)

            # release.py then checks the base tree and root.erofs against the certificate.
            r = self._run_build_sh("release", out, NEX_RELEASE="1", NEX_MODULE_CERT=str(cert))
            self.assertEqual(r.returncode, 99, r.stderr)
            self.assertIn("docker run called", r.stderr)

    def test_release_py_verifies_module_certificate_inside_root_erofs(self):
        import hashlib
        from unittest import mock

        good = b"release-der-cert"
        good_sha = hashlib.sha256(good).hexdigest()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            (out / "root.erofs").write_bytes(b"erofs")
            (out / "root.verity").write_bytes(b"verity")
            (out / "roothash").write_text("a" * 64 + "\n")
            base_cert = out / "base/usr/share/nex/keys/nex-module.der"
            base_cert.parent.mkdir(parents=True)
            base_cert.write_bytes(good)

            # Tree matches, but root.erofs carries a different (e.g. dev) certificate -> must fail.
            def fake_run_mismatch(cmd, **kw):
                if cmd[0] == "veritysetup":
                    return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
                if cmd[0] == "dump.erofs":
                    return subprocess.CompletedProcess(cmd, 0, stdout=b"dev-der-cert", stderr=b"")
                raise AssertionError(f"unexpected command: {cmd}")

            with mock.patch.object(image_release.subprocess, "run", side_effect=fake_run_mismatch):
                with self.assertRaisesRegex(RuntimeError, "root.erofs module certificate"):
                    image_release.verify_release_image_cert(str(out), good_sha)

            # veritysetup verify failure -> must fail.
            def fake_run_verity_fail(cmd, **kw):
                if cmd[0] == "veritysetup":
                    raise subprocess.CalledProcessError(1, cmd)
                raise AssertionError(f"unexpected command: {cmd}")

            with mock.patch.object(image_release.subprocess, "run", side_effect=fake_run_verity_fail):
                with self.assertRaises(subprocess.CalledProcessError):
                    image_release.verify_release_image_cert(str(out), good_sha)

            # Both root.erofs and base tree match, verity verifies -> passes.
            def fake_run_ok(cmd, **kw):
                if cmd[0] == "veritysetup":
                    return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")
                if cmd[0] == "dump.erofs":
                    self.assertIn("--path=/usr/share/nex/keys/nex-module.der", cmd)
                    return subprocess.CompletedProcess(cmd, 0, stdout=good, stderr=b"")
                raise AssertionError(f"unexpected command: {cmd}")

            with mock.patch.object(image_release.subprocess, "run", side_effect=fake_run_ok):
                image_release.verify_release_image_cert(str(out), good_sha)

    def test_modules_are_built_from_the_snapshot_the_image_is_pinned_to(self):
        # The base image's zfsutils-linux and zfs-zed come from image/snapshot; modules from another snapshot would be another OpenZFS.
        text, _ = self.sources()
        self.assertIn("snapshot.debian.org/archive/debian/20300101T000000Z/", text)
        self.assertIn("snapshot.debian.org/archive/debian-security/20300101T000000Z/", text)

    def test_zfs_builder_bootstraps_https_without_live_package_sources(self):
        for rel in ('zfs-builder/Dockerfile', 'zfs-signer/Dockerfile'):
            dockerfile = (IMAGE / rel).read_text()
            self.assertRegex(dockerfile, r'ARG BUILDER_BASE=debian@sha256:[0-9a-f]{64}', rel)
            self.assertRegex(dockerfile, r'COPY --from=buildpack-deps@sha256:[0-9a-f]{64} /etc/ssl/certs/ca-certificates\.crt /etc/ssl/certs/ca-certificates\.crt', rel)
            self.assertIn('Acquire::https::CaInfo "/etc/ssl/certs/ca-certificates.crt";', dockerfile, rel)
            self.assertNotIn('apt-get install -y --no-install-recommends ca-certificates;', dockerfile, rel)
        signer_code = "\n".join(line for line in (IMAGE / 'zfs-signer/Dockerfile').read_text().splitlines() if not line.lstrip().startswith("#"))
        for forbidden in ('build-essential', 'dkms', 'zfs-dkms'):
            self.assertNotIn(forbidden, signer_code, f'signer image must not install {forbidden}')
        self.assertNotRegex(signer_code, r'apt-get install[^\n]*linux-headers-')

    def test_zfs_signer_parses_staged_metadata_as_data_and_refuses_shell_injection(self):
        script = (ROOT / "scripts/build-zfs-modules.sh").read_text()
        start = script.index("# Read the metadata as data")
        end = script.index("[ -d /stage/ko ]", start)
        snippet = script[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            meta = Path(tmp, "meta")
            pwned = Path(tmp, "pwned")
            body = snippet.replace("/stage/meta", str(meta)) + '\nprintf "%s|%s|%s|%s" "$zver" "$zsrc" "$khdr" "$ext"\n'

            meta.write_text("zver=2.3.2-2~bpo13+1\nzsrc=zfs-linux\nkhdr=6.12.107-1\next=.xz\n")
            ok = subprocess.run(["sh", "-eu", "-c", body], capture_output=True, text=True)
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertEqual(ok.stdout, "2.3.2-2~bpo13+1|zfs-linux|6.12.107-1|.xz")

            # Empty ext is also allowed (uncompressed kernel modules).
            meta.write_text("zver=2.3.2-2\nzsrc=zfs-linux\nkhdr=6.12.107-1\next=\n")
            ok_empty = subprocess.run(["sh", "-eu", "-c", body], capture_output=True, text=True)
            self.assertEqual(ok_empty.returncode, 0, ok_empty.stderr)
            self.assertEqual(ok_empty.stdout, "2.3.2-2|zfs-linux|6.12.107-1|")

            # Shell injection, extra keys, and unsafe ext values must be rejected without executing commands.
            for bad in (
                f"zver=$(touch {pwned})\nzsrc=zfs-linux\nkhdr=6.12.107-1\next=.xz\n",
                f"zver=2.3.2-2\nzsrc=zfs-linux\nkhdr=6.12.107-1\next=.xz\ntouch {pwned}\n",
                "zver=2.3.2-2\nzsrc=zfs-linux\nkhdr=6.12.107-1\next=.gz\n",
                "zver=2.3.2-2\nzsrc=zfs-linux\nkhdr=6.12.107-1\next=axz\n",
                "zsrc=zfs-linux\nkhdr=6.12.107-1\next=.xz\n",
            ):
                meta.write_text(bad)
                res = subprocess.run(["sh", "-eu", "-c", body], capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0, f"expected refusal for {bad!r}")
                self.assertFalse(pwned.exists(), f"shell injection executed for {bad!r}")

            # Verify /stage/ko directory symlink refusal and whole-basename validation (rejecting multiline names).
            dir_check_start = script.index("[ -d /stage/ko ]")
            dir_check_end = script.index("\nsign=$(find", dir_check_start)
            ko_dir_check = script[dir_check_start:dir_check_end]
            name_check_start = script.index("case $n in", dir_check_start)
            name_check_end = script.index("esac", name_check_start) + len("esac")
            ko_name_check = script[name_check_start:name_check_end]

            real_ko = Path(tmp, "real_ko")
            real_ko.mkdir()
            link_ko = Path(tmp, "link_ko")
            link_ko.symlink_to(real_ko)
            r_link = subprocess.run(["sh", "-eu", "-c", ko_dir_check.replace("/stage/ko", str(link_ko))], capture_output=True, text=True)
            self.assertNotEqual(r_link.returncode, 0, "symlinked /stage/ko must be rejected")

            for good_name in ("zfs.ko", "spl.ko", "my_mod-1.2.ko"):
                r_ok = subprocess.run(["sh", "-eu", "-c", 'n=$1; ' + ko_name_check, "sh", good_name], capture_output=True, text=True)
                self.assertEqual(r_ok.returncode, 0, f"{good_name!r}: {r_ok.stderr}")
            for bad_name in ("evil\nzfs.ko", "zfs.ko\nevil", ".hidden.ko", "bad$name.ko", "zfs.ko.bak", ""):
                r_bad = subprocess.run(["sh", "-eu", "-c", 'n=$1; ' + ko_name_check, "sh", bad_name], capture_output=True, text=True)
                self.assertNotEqual(r_bad.returncode, 0, f"unsafe module name {bad_name!r} was accepted")

    def test_postinst_strips_hostid_for_reproducibility_and_unique_zfs_hostid(self):
        postinst = (IMAGE / 'mkosi.postinst.chroot').read_text()
        self.assertIn('rm -f /etc/hostid', postinst)

    def test_an_explicit_snapshot_still_overrides_the_pin(self):
        text, _ = self.sources(NEX_SNAPSHOT="20310202T000000Z")
        self.assertIn("archive/debian/20310202T000000Z/", text)
        self.assertNotIn("20300101T000000Z", text)


class VendorResetModuleBuildTest(unittest.TestCase):
    """scripts/build-vendor-reset-module.sh in a copy of the tree with a fake docker: which container gets network and the key."""

    def test_builder_bootstraps_https_without_live_package_sources(self):
        dockerfile = (IMAGE / 'mkosi.images/nex-gpu-reset/vendor-reset-builder/Dockerfile').read_text()
        self.assertRegex(dockerfile, r'COPY --from=buildpack-deps@sha256:[0-9a-f]{64} /etc/ssl/certs/ca-certificates\.crt /etc/ssl/certs/ca-certificates\.crt')
        self.assertIn('Acquire::https::CaInfo "/etc/ssl/certs/ca-certificates.crt";', dockerfile)
        bootstrap = dockerfile.index('COPY --from=')
        sources = dockerfile.index('cp /etc/nex-builder-sources.list /etc/apt/sources.list')
        first_update = dockerfile.index('apt-get update')
        self.assertLess(bootstrap, sources)
        self.assertLess(dockerfile.index('rm -f /etc/apt/sources.list.d/debian.sources'), first_update)
        self.assertLess(sources, first_update)
        self.assertNotIn('apt-get', dockerfile[:sources])
        self.assertIn('ca-certificates', dockerfile[first_update:])
        self.assertNotRegex(dockerfile, r'(?i)verify-(?:peer|host)|allow-unauthenticated|trusted=yes|http://')

    def test_pin_is_a_full_commit_id(self):
        pin = dict(line.split("=", 1) for line in (IMAGE / "mkosi.images/nex-gpu-reset/vendor-reset.pin").read_text().splitlines()
                   if line and not line.startswith("#"))
        self.assertRegex(pin["commit"], r"^[0-9a-f]{40}$")
        self.assertTrue(pin["repository"].startswith("https://"))

    def build(self, pin_commit=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "scripts").mkdir()
            shutil.copy(ROOT / "scripts/build-vendor-reset-module.sh", root / "scripts")
            layer = root / "image/mkosi.images/nex-gpu-reset"
            (layer / "vendor-reset-builder").mkdir(parents=True)
            (layer / "vendor-reset-builder/Dockerfile").write_text("FROM scratch\n")
            pin = (IMAGE / "mkosi.images/nex-gpu-reset/vendor-reset.pin").read_text()
            if pin_commit:
                pin = re.sub(r"(?m)^commit=.*$", "commit=" + pin_commit, pin)
            (layer / "vendor-reset.pin").write_text(pin)
            (root / "image/snapshot").write_text("20300101T000000Z\n")
            (root / "bin").mkdir()
            fake = root / "bin/docker"
            fake.write_text(
                '#!/usr/bin/env python3\n'
                'import json, pathlib, sys\n'
                'if sys.argv[1] == "image":\n'
                '    if "--format" in sys.argv:\n'
                '        print("sha256:test")\n'
                '        sys.exit(0)\n'
                '    sys.exit(1)\n'
                'if sys.argv[1] == "run":\n'
                '    args = sys.argv[2:]\n'
                '    mounts = [a.split(":/", 1) for a, flag in zip(args[1:], args) if flag == "-v"]\n'
                '    targets = ["/" + m[1].split(":")[0] for m in mounts]\n'
                '    network = args[args.index("--network") + 1] if "--network" in args else "default"\n'
                '    with open(pathlib.Path(__file__).parent / "runs.json", "a") as log:\n'
                '        log.write(json.dumps({"network": network, "targets": targets}) + chr(10))\n'
                '    if network == "default":\n'
                '        stage = mounts[0][0]\n'
                '        (pathlib.Path(stage) / "source.tar").write_bytes(b"source")\n'
                '    sys.stdin.buffer.read()\n')
            fake.chmod(0o755)
            (root / "module.key").write_text("key\n")
            (root / "module.crt").write_text("cert\n")
            environ = {k: v for k, v in os.environ.items() if not k.startswith("NEX_")}
            environ.update(PATH=f"{root / 'bin'}:{os.environ['PATH']}", NEX_MODULE_KEY=str(root / "module.key"),
                           NEX_MODULE_CERT=str(root / "module.crt"))
            result = subprocess.run(["sh", str(root / "scripts/build-vendor-reset-module.sh"), "--base-tree", str(root / "base"),
                                     "--kver", "6.12.0-test", "--out", str(root / "out")],
                                    cwd=root, env=environ, capture_output=True, text=True)
            runs = root / "bin/runs.json"
            return result, [json.loads(line) for line in runs.read_text().splitlines()] if runs.exists() else [], (root / "out.source.tar").exists()

    def test_only_the_fetch_has_network_and_only_the_signer_sees_the_key(self):
        result, runs, kept = self.build()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual([r["network"] for r in runs], ["default", "none", "none"])
        self.assertEqual([any(t.startswith("/keys") for t in r["targets"]) for r in runs], [False, False, True])
        self.assertTrue(kept, "the exact source is kept as corresponding source")

    def test_a_pin_that_is_not_a_full_commit_id_builds_nothing(self):
        result, runs, _ = self.build(pin_commit="main")
        self.assertEqual(result.returncode, 1)
        self.assertIn("40-character commit ID", result.stderr)
        self.assertEqual(runs, [])


class InitrdModulesTest(unittest.TestCase):
    """image/mkosi.conf: the initrd include list must select the drivers that find the disk."""

    def patterns(self):
        text = (IMAGE / "mkosi.conf").read_text()
        match = re.search(r"(?m)^KernelModulesInitrdInclude=\n((?:[ \t]+\S+\n)+)", text.replace("\r\n", "\n"))
        assert match
        block = match.group(1)
        return [line.strip() for line in block.splitlines()]

    def test_every_disk_driver_matches_the_way_mkosi_matches(self):
        # mkosi 25.3 (kmod.filter_kernel_modules) searches "|".join(patterns) in the module path below kernel/,
        # e.g. "drivers/block/virtio_blk.ko.xz". A pattern that starts with "/" cannot match a directory there.
        regex = re.compile("|".join(self.patterns()))
        for module in ("drivers/block/virtio_blk.ko.xz", "drivers/virtio/virtio_pci.ko.xz", "drivers/virtio/virtio_scsi.ko.xz",
                       "drivers/scsi/sd_mod.ko.xz", "drivers/scsi/mpt3sas/mpt3sas.ko.xz", "drivers/ata/ahci.ko.xz",
                       "drivers/nvme/host/nvme.ko.xz", "drivers/md/raid1.ko.xz", "drivers/md/md-mod.ko.xz",
                       "drivers/usb/host/xhci-pci.ko.xz", "drivers/usb/storage/usb-storage.ko.xz", "drivers/hv/hv_vmbus.ko.xz",
                       "drivers/xen/xen-blkback/xen-blkback.ko.xz", "fs/erofs/erofs.ko.xz", "fs/overlayfs/overlay.ko.xz",
                       "fs/nls/nls_cp437.ko.xz", "drivers/md/dm-verity.ko.xz", "drivers/pci/controller/vmd.ko.xz"):
            self.assertIsNotNone(regex.search(module), f"the initrd would not carry {module}")

    def test_host_initrd_can_load_vfio_before_a_graphics_driver(self):
        regex = re.compile("|".join(self.patterns()))
        for module in ("drivers/vfio/vfio.ko.xz", "drivers/vfio/pci/vfio-pci.ko.xz",
                       "drivers/vfio/pci/vfio-pci-core.ko.xz", "drivers/vfio/vfio_iommu_type1.ko.xz"):
            self.assertIsNotNone(regex.search(module), f"early GPU binding needs {module}")

    def test_controller_initrd_includes_nls_the_way_mkosi_matches(self):
        text = (IMAGE / "controller/mkosi.conf").read_text().replace("\r\n", "\n")
        match = re.search(r"(?m)^KernelModulesInitrdInclude=\n((?:[ \t]+\S+\n)+)", text)
        assert match
        block = match.group(1)
        regex = re.compile("|".join(line.strip() for line in block.splitlines()))
        self.assertIsNotNone(regex.search("fs/nls/nls_cp437.ko.xz"))

    def test_network_and_graphics_drivers_stay_out(self):
        regex = re.compile("|".join(self.patterns()))
        for module in ("drivers/net/ethernet/intel/i40e/i40e.ko.xz", "drivers/gpu/drm/drm.ko.xz", "sound/core/snd.ko.xz",
                       "net/netfilter/x_tables.ko.xz"):
            self.assertIsNone(regex.search(module), f"{module} belongs to the verity root, not the initrd")

    def test_host_cmdline_disables_nvme_power_state_latency_and_shows_status_on_monitor(self):
        text = (IMAGE / "release.py").read_text()
        match = re.search(r'(?m)^CMDLINE = "([^"]*)"', text)
        assert match
        host = match.group(1)
        self.assertIn("nvme_core.default_ps_max_latency_us=0", host.split())
        # The last console= is /dev/console, where systemd prints stop-job countdowns; tty0 is the monitor.
        self.assertEqual([arg for arg in host.split() if arg.startswith("console=")][-1], "console=tty0")

    def test_host_shutdown_asks_every_guest_at_once(self):
        # libvirt-guests.sh assigns Debian's defaults (ON_SHUTDOWN=shutdown, SHUTDOWN_TIMEOUT=300, sequential) before it
        # sources this file. Sequential shutdown waits 300 s per unresponsive guest, and in parallel mode guests queued
        # beyond the limit get no request once the shared budget expires; any other key would change shutdown semantics.
        conf = (IMAGE / "mkosi.extra/etc/default/libvirt-guests").read_text()
        settings = dict(line.split("=", 1) for line in conf.splitlines() if line.strip() and not line.startswith("#"))
        self.assertEqual(list(settings), ["PARALLEL_SHUTDOWN"])
        self.assertGreaterEqual(int(settings["PARALLEL_SHUTDOWN"]), 256)

    def test_zfs_module_version_is_pinned_to_packages_lock_and_retained_in_source_bundle(self):
        build_sh = (IMAGE / "build.sh").read_text()
        self.assertIn("zfs_lock=$(awk '$1 == \"zfsutils-linux\" {print $2; exit}'", build_sh)
        self.assertIn('ZFS_DKMS_VERSION="$zfs_lock"', build_sh)
        self.assertIn('[ "$zver" = "$zfs_lock" ]', build_sh)
        # Source bundle must retain external upstream sources of nex-* repacked packages (such as
        # nex-zfs-modules -> Source: zfs-linux) while still excluding Nex's own nex-* sources.
        bundle_py = (ROOT / "scripts/build-source-bundle.py").read_text()
        self.assertIn("not row['source_package'].startswith('nex-')", bundle_py)
        self.assertNotIn("if row['source_package'] and not row['package'].startswith('nex-')", bundle_py)


if __name__ == "__main__":
    unittest.main()
