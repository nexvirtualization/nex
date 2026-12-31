# SPDX-License-Identifier: AGPL-3.0-only
"""Consistency of the image sources: the places that must agree with internal/hostimage and with each other."""
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path

from _support import load_module

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*parts):
    with open(os.path.join(ROOT, *parts)) as f:
        return f.read()


def load_release(label="dev", sequence="0"):
    """image/release.py imported fresh with the build's label and sequence in the environment."""
    old = {k: os.environ.get(k) for k in ("NEX_LABEL", "NEX_SEQUENCE")}
    os.environ.update(NEX_LABEL=label, NEX_SEQUENCE=sequence)
    try:
        return load_module("image/release.py", "nex_release_under_test")
    finally:
        for k, v in old.items():
            os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v)


def search(pattern, text, flags=0):
    match = re.search(pattern, text, flags)
    assert match is not None, pattern
    return match


def go_const(text, name):
    return search(rf"\b{name}\s*=\s*([^\s/]+)", text).group(1)


def names(*parts):
    return {l.split("#", 1)[0].strip() for l in read(*parts).splitlines() if l.split("#", 1)[0].strip()}


class ImageLayoutTest(unittest.TestCase):
    def test_denylist_is_not_requested(self):
        self.assertEqual(names("image", "base.packages") & names("image", "denylist.txt"), set())

    def test_data_label_agrees_across_sources(self):
        go = read("internal", "hostimage", "layout.go")
        label = search(r'DataLabel\s*=\s*"([^"]+)"', go).group(1)
        self.assertIn(f"LABEL={label} /var ", read("image", "mkosi.extra", "etc", "fstab"))

    def test_overlay_unit_uses_the_upper_the_installer_seeds(self):
        go = read("internal", "hostimage", "install.go")
        upper = search(r'etcUpper\s*=\s*"([^"]+)"', go).group(1)
        work = search(r'etcWork\s*=\s*"([^"]+)"', go).group(1)
        unit = read("image", "initrd", "usr", "lib", "systemd", "system", "nex-etc-overlay.service")
        self.assertIn(f"upperdir=/sysroot/var/{upper},workdir=/sysroot/var/{work}", unit)
        for forbidden in ("index=on", "metacopy=on", "redirect_dir=on", "xino=on"):
            self.assertNotIn(forbidden, unit)

    def test_esp_sync_unit_runs_a_command_the_cli_has(self):
        unit = read("image", "mkosi.extra", "usr", "lib", "systemd", "system", "nex-esp-sync.service")
        cmd = search(r"ExecStart=/usr/bin/nex-hostimage (\S+)", unit).group(1)
        self.assertIn(f'case "{cmd}"', read("cmd", "nex-hostimage", "main.go"))
        self.assertIn("After=nex-bless-boot.service", unit)

    def test_no_host_keys_or_machine_id_in_sources(self):
        for _, _, files in os.walk(os.path.join(ROOT, "image", "mkosi.extra")):
            for f in files:
                self.assertFalse(f.startswith("ssh_host_"), f)
        self.assertFalse(os.path.exists(os.path.join(ROOT, "image", "mkosi.extra", "etc", "machine-id")))
        post = read("image", "mkosi.postinst.chroot")
        self.assertIn(": > /etc/machine-id", post)
        self.assertIn("rm -f /etc/ssh/ssh_host_*_key", post)

    def test_firstboot_generates_keys_only_when_missing(self):
        unit = read("image", "mkosi.extra", "usr", "lib", "systemd", "system", "nex-firstboot.service")
        self.assertIn("ConditionPathExists=!/etc/ssh/ssh_host_ed25519_key", unit)
        self.assertIn("Before=ssh.service", unit)

    def test_initrd_failure_ends_in_a_reboot_never_a_locked_shell(self):
        # The initrd root account is locked and SYSTEMD_SULOGIN_FORCE is not set, so emergency/rescue would end at a
        # console that refuses the login. Every failure reboots after a pause; an armed entry spent its try in the menu.
        d = os.path.join("image", "initrd", "usr", "lib", "systemd", "system")
        paced = read(d, "nex-initrd-reboot-paced.service")
        self.assertIn("ExecStart=/usr/bin/systemctl --force reboot", paced)
        self.assertRegex(paced, r"(?m)^ExecStartPre=/usr/bin/sleep [1-9]\d*$")
        self.assertNotIn("Condition", paced)
        for target in ("emergency.service.d", "rescue.service.d"):
            drop = read(d, target, "10-nex-reboot.conf")
            self.assertRegex(drop, r"(?m)^Wants=nex-initrd-reboot-paced\.service$")
            self.assertRegex(drop, r"(?m)^After=nex-initrd-reboot-paced\.service$")
            self.assertNotIn("ExecStart", drop)

    def test_boot_check_ends_before_its_unit_timeout(self):
        script = read("image", "mkosi.extra", "usr", "libexec", "nex", "nex-boot-check")
        unit = read("image", "mkosi.extra", "usr", "lib", "systemd", "system", "nex-boot-check.service")
        budget = int(search(r"NEX_BOOT_CHECK_BUDGET:-(\d+)", script).group(1))
        limit = int(search(r"^TimeoutStartSec=(\d+)$", unit, re.M).group(1))
        # budget + one command timeout (30 s) + the bad mark (60 s) must leave the script, not systemd, the last word.
        self.assertGreaterEqual(limit, budget + 30 + 60 + 120)

    def test_boot_check_gives_up_when_its_time_budget_is_used_up(self):
        if os.name == "nt":
            self.skipTest("needs a POSIX shell")
        if os.geteuid() == 0:
            self.skipTest("the script writes below /var and /etc; run it unprivileged")
        script = os.path.join(ROOT, "image", "mkosi.extra", "usr", "libexec", "nex", "nex-boot-check")
        with tempfile.TemporaryDirectory() as stubs:
            for name, body in (("systemctl", "exit 1"), ("findmnt", "echo ext4")):
                with open(os.path.join(stubs, name), "w") as f:
                    f.write("#!/bin/sh\n" + body + "\n")
                os.chmod(os.path.join(stubs, name), 0o755)
            env = dict(os.environ, PATH=stubs + os.pathsep + os.environ["PATH"], NEX_BOOT_CHECK_TRIES="1000",
                       NEX_BOOT_CHECK_WAIT="1", NEX_BOOT_CHECK_BUDGET="2")
            started = time.monotonic()
            run = subprocess.run(["sh", script], env=env, capture_output=True, text=True, timeout=60)
        # 1000 tries of 1 s would take far longer: only the elapsed-time budget ends the loop.
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(run.returncode, 1)
        self.assertIn("nex-boot-check:", run.stderr)

    def test_boot_check_requires_openzfs_only_for_cached_pools(self):
        if os.name == "nt":
            self.skipTest("needs a POSIX shell")
        script = os.path.join(ROOT, "image", "mkosi.extra", "usr", "libexec", "nex", "nex-boot-check")
        healthy = {"findmnt": 'case "$*" in */etc*) echo overlay ;; esac', "systemctl": "exit 1",
                   "modprobe": "exit 0", "zpool": "exit 0", "zfs": "exit 0"}

        def boot_check(root, **stubs):
            # PATH holds only the stubs and the few tools the script needs, so a missing stub is a missing command.
            with tempfile.TemporaryDirectory() as bindir:
                for tool in ("sh", "timeout", "mkdir", "rm", "cut", "basename", "sleep"):
                    os.symlink(shutil.which(tool), os.path.join(bindir, tool))
                for name, body in {**healthy, **stubs}.items():
                    if body is not None:
                        path = os.path.join(bindir, name)
                        with open(path, "w") as f:
                            f.write("#!/bin/sh\n" + body + "\n")
                        os.chmod(path, 0o755)
                env = dict(PATH=bindir, NEX_BOOT_CHECK_TRIES="1", NEX_BOOT_CHECK_WAIT="0", NEX_BOOT_CHECK_STATE_ROOT=root,
                           NEX_BOOT_CHECK_ZFS_DEV=os.path.join(root, "no-zfs-device"))
                return subprocess.run([os.path.join(bindir, "sh"), script], env=env, capture_output=True, text=True, timeout=60)

        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, "etc", "zfs"))
            cache = os.path.join(root, "etc", "zfs", "zpool.cache")
            # No cached pool, or an empty cache: OpenZFS is not needed for this boot.
            self.assertEqual(boot_check(root, modprobe="exit 1", zpool=None).returncode, 0)
            open(cache, "w").close()
            self.assertEqual(boot_check(root, modprobe="exit 1", zpool=None).returncode, 0)
            with open(cache, "wb") as f:
                f.write(b"cached pool")
            self.assertEqual(boot_check(root).returncode, 0)
            for stubs, problem in (
                ({"zpool": None}, "OpenZFS tools are missing"),
                ({"modprobe": "exit 1"}, "OpenZFS kernel module is unavailable"),
                ({"zpool": "exit 1"}, "OpenZFS kernel module is unavailable"),
                ({"systemctl": 'case "$*" in *is-failed*zfs-import-cache*) exit 0 ;; esac; exit 1'}, "zfs-import-cache.service failed"),
                ({"systemctl": 'case "$*" in *is-failed*zfs-mount*) exit 0 ;; esac; exit 1'}, "zfs-mount.service failed"),
            ):
                run = boot_check(root, **stubs)
                self.assertEqual(run.returncode, 1, stubs)
                self.assertIn(problem, run.stderr)

    def test_root_home_is_a_link_to_the_directory_tmpfiles_creates(self):
        post = read("image", "mkosi.postinst.chroot")
        target = search(r"^ln -s (\S+) /root$", post, re.M).group(1)
        self.assertRegex(read("image", "mkosi.extra", "usr", "lib", "tmpfiles.d", "nex.conf"),
                         rf"(?m)^d /{target} 0700 root root ")

    def test_swtpm_local_ca_state_directory_exists_on_the_data_volume(self):
        # nex-data hides the swtpm-localca state directory created by swtpm-tools under /var.
        # libvirt runs swtpm_setup as tss, which cannot create it under /var/lib.
        # tmpfiles.d must recreate it with the package permissions before the first vTPM start.
        self.assertIn("swtpm-tools", names("image", "base.packages"))
        self.assertRegex(read("image", "mkosi.extra", "usr", "lib", "tmpfiles.d", "nex.conf"),
                         r"(?m)^d /var/lib/swtpm-localca 0750 tss root -$")

    def test_initrd_assembles_any_nex_data_mirror(self):
        conf = read("image", "initrd", "etc", "mdadm", "mdadm.conf")
        self.assertIn("HOMEHOST <ignore>", conf)
        self.assertFalse(re.search(r"^ARRAY", conf, re.M))

    def test_release_uki_name_matches_the_go_reader(self):
        py, go = read("image", "release.py"), read("internal", "hostimage", "release.go")
        self.assertIn('uki = f"nex-core_{LABEL}_{SEQ}.efi"', py)
        self.assertIn("nex-core_[A-Za-z0-9.~_-]+_[0-9]+", go)

    def test_release_label_is_one_the_go_reader_accepts(self):
        rel = load_release()
        pattern = search(r"nex-core_(\[[^\]]+\]\+)_", read("internal", "hostimage", "release.go")).group(1)
        self.assertEqual(rel.LABEL_RE, pattern)
        for bad in ("a+b", "a b", "a/b", "", "é"):
            with self.assertRaises(SystemExit, msg=bad):
                load_release(bad)
        with self.assertRaises(SystemExit):
            load_release("dev", "-1")
        load_release("2026.10.2-1~rc_1", "7")

    def test_uki_sorts_by_sequence_whatever_the_label(self):
        # sd-boot orders one IMAGE_ID by IMAGE_VERSION (VERSION when absent) as a version string, newest first. The
        # sequence alone, zero padded, makes that the numeric order BootOrder models; a label in it would not.
        entries = []
        for seq, label in ((2, "2026.10.2"), (3, "2026.10.2-1"), (10, "2026.9"), (9, "2026.10.2.1")):
            fields = dict(l.split("=", 1) for l in load_release(label, str(seq)).uki_os_release("Nex Core", "nex-core").splitlines())
            self.assertEqual(fields["VERSION"], fields["IMAGE_VERSION"])
            entries.append((fields["IMAGE_VERSION"].strip('"'), seq))
        self.assertEqual([seq for _, seq in sorted(entries)], sorted(seq for _, seq in entries))

    def test_data_partition_number_agrees_with_the_installer(self):
        go = read("internal", "hostimage", "install.go")
        index = go_const(go, "DataIndex")
        installer = read("installer", "nex-image-install.sh")
        self.assertEqual(set(re.findall(r'partition "\$disk" (\d+)', installer)), {index})
        self.assertIn('Planned{DataIndex, DataLabel,', read("internal", "hostimage", "layout.go"))

    def test_installer_finds_the_data_volume_by_the_label_the_plan_writes(self):
        label = go_const(read("internal", "hostimage", "layout.go"), "DataLabel").strip('"')
        installer = read("installer", "nex-image-install.sh")
        for probe in (f"E:ID_PART_ENTRY_NAME={label}", f"E:ID_FS_LABEL={label}", f"$DEV/md/{label}"):
            self.assertIn(probe, installer)

    def test_partition_names_in_the_installer_exist_in_the_plan(self):
        layout = read("internal", "hostimage", "layout.go")
        planned = set(re.findall(r'\{"(nex-[a-z0-9-]+)", type', layout))
        planned |= {go_const(layout, name).strip('"') for name in ("BIOSLabel", "ESPLabel", "DataLabel")}
        self.assertEqual(len(planned), 7)
        used = set()
        for path in (("installer", "nex-image-install.sh"),):
            used |= set(re.findall(r"\bnex-(?:esp|data|(?:root|verity)-[a-z0-9]+)\b", read(*path)))
        self.assertTrue(used)
        self.assertLessEqual(used, planned)

    def test_root_can_sign_in_at_the_console_and_over_ssh(self):
        # Debian marks login as required but not Essential. Without /usr/bin/login,
        # agetty exits before the password prompt. sshd also rejects root passwords by default.
        self.assertIn("login", names("image", "base.packages"))
        self.assertIn("login", names("image", "controller", "controller.packages"))
        self.assertIn("login", {l.split("\t")[0] for l in read("image", "packages.lock").splitlines()})
        conf = {l.split()[0]: l.split()[1] for l in read("image", "mkosi.extra", "etc", "ssh", "sshd_config.d", "00-nex-core.conf").splitlines()
                if l.strip() and not l.startswith("#")}
        self.assertEqual(conf, {"PermitRootLogin": "yes", "PasswordAuthentication": "yes"})

    def test_package_lock_names_each_package_once(self):
        # image-lock.py keeps the last row per name, so a duplicate can hide an origin=nex entry.
        rows = [l.split("\t")[0] for l in read("image", "packages.lock").splitlines()]
        self.assertEqual([n for n in set(rows) if rows.count(n) > 1], [])

    def test_bond_ifupdown_hooks_are_in_the_base_image(self):
        """Image lock includes ifenslave; Core gates on /etc/network/if-pre-up.d/ifenslave.

        No in-tree rootfs file list for that hook; assembled-image verification remains residual.
        """
        hook = "etc/network/if-pre-up.d/ifenslave"
        self.assertIn("ifenslave", names("image", "base.packages"))
        self.assertIn("ifenslave", {line.split("\t")[0] for line in read("image", "packages.lock").splitlines()})
        for path in (("internal", "vmhost", "bond_lifecycle.go"),
                     ("internal", "vmhost", "management_bond_mutation.go")):
            self.assertIn(hook, read(*path))


class ControllerProfileTest(unittest.TestCase):
    """The Controller guest image (image/controller) against the two-disk contract of internal/vmhost and the single-disk build."""

    def test_data_disk_is_the_second_virtio_disk_the_domain_defines(self):
        go = read("internal", "vmhost", "engine.go")
        self.assertIn('Source: sourceXML{File: j.Disk}, Target: targetXML{Dev: "vdb", Bus: "virtio"}', go)
        fstab = read("image", "controller", "mkosi.extra", "etc", "fstab")
        # Made on a blank disk only (x-systemd.makefs) and mounted in the initrd, where the /etc overlay needs it.
        self.assertRegex(fstab, r"(?m)^/dev/vdb /var ext4 [^ ]*x-initrd\.mount[^ ]*x-systemd\.makefs ")

    def test_guest_has_no_apt_update_helper(self):
        payload = read("appliance", "build-controller-payload.sh") + read("image", "controller", "mkosi.postinst.chroot")
        packages = names("image", "controller", "controller.packages")
        for forbidden in ("apply-update", "nex-controller-update.path", "nex-controller-update.service", "updates.conf", "nex.sources"):
            self.assertNotIn(forbidden, payload)
        self.assertEqual({p for p in packages if p in ("apt", "dpkg", "unattended-upgrades")}, set())

    def test_initrd_overlay_parts_exist_and_the_requires_entry_stays_a_link(self):
        release = read("image", "release.py")
        parts = re.findall(r'"(usr/lib/systemd/system/[^"]+)"', release[release.index("def controller"):])
        self.assertTrue(parts)
        for part in parts:
            self.assertTrue(os.path.lexists(os.path.join(ROOT, "image", "initrd", part)), part)
        # systemd ignores copies in .requires directories, leaving the guest's /etc read-only.
        link = os.path.join(ROOT, "image", "initrd", "usr", "lib", "systemd", "system", "initrd-fs.target.requires", "nex-etc-overlay.service")
        if os.name == "nt":
            self.skipTest("a Windows checkout has no symlinks")
        self.assertTrue(os.path.islink(link))
        self.assertEqual(os.readlink(link), "../nex-etc-overlay.service")
        self.assertTrue(os.path.isfile(link))
        self.assertIn("follow_symlinks=False", release)

    def test_readiness_marker_path_is_writable_on_the_data_disk(self):
        # The root is read-only: the marker the host probes is a link into /var/lib/nex-controller, written through by firstboot.
        post = read("image", "controller", "mkosi.postinst.chroot")
        self.assertIn("ln -s /var/lib/nex-controller/appliance-ready.json /usr/local/share/nex/dist/appliance-ready.json", post)
        self.assertIn(".resolve()", read("appliance", "firstboot.py"))


class HostDockerTest(unittest.TestCase):
    """Docker in the host image for applications: off until Core starts it, local socket only, remapped, capped."""

    EXTRA = ("image", "mkosi.extra")

    def test_docker_is_in_the_image_and_disabled_by_preset(self):
        self.assertLessEqual({"docker.io", "docker-cli"}, names("image", "base.packages"))
        lock = {line.split("\t")[0] for line in read("image", "packages.lock").splitlines()}
        self.assertLessEqual({"docker.io", "docker-cli", "containerd", "runc", "tini"}, lock)
        # Debian's shipped Docker: Nex rebuilds none of it, unlike its origin=nex packages.
        rebuilt = {line.split("\t")[0] for line in read("image", "packages.lock").splitlines() if "origin=nex" in line}
        self.assertFalse(rebuilt & {"docker.io", "docker-cli", "containerd", "runc", "tini"})
        # 10-nex.preset sorts before the generated 20-nex-image.preset, so its disable wins over the packages' enable links
        # when mkosi applies the presets.
        preset = read(*self.EXTRA, "usr", "lib", "systemd", "system-preset", "10-nex.preset").splitlines()
        for unit in ("docker.service", "docker.socket", "containerd.service"):
            self.assertIn(f"disable {unit}", preset)
            self.assertNotIn(f"enable {unit}", preset)

    def test_daemon_listens_on_its_socket_only_with_containers_in_the_capped_slice(self):
        config = json.loads(read(*self.EXTRA, "etc", "docker", "daemon.json"))
        self.assertNotIn("hosts", config)  # Debian's unit passes -H fd://; nothing listens on TCP
        # Containers run as Docker's normal root, so files on shares belong to the user an app runs as.
        self.assertNotIn("userns-remap", config)
        self.assertEqual((config["no-new-privileges"], config["live-restore"]), (True, False))
        self.assertEqual((config["cgroup-parent"], config["exec-opts"]), ("nex-apps.slice", ["native.cgroupdriver=systemd"]))
        self.assertEqual(config["default-address-pools"], [{"base": "172.30.0.0/16", "size": 24}])
        self.assertTrue(config["bip"].startswith("172.30."))
        accounts = read(*self.EXTRA, "usr", "lib", "sysusers.d", "nex-docker.conf")
        self.assertRegex(accounts, r"(?m)^g docker -$")
        self.assertRegex(read(*self.EXTRA, "usr", "lib", "systemd", "system", "nex-apps.slice"), r"(?m)^MemoryMax=75%$")
        for unit in ("docker.service", "containerd.service"):
            self.assertRegex(read(*self.EXTRA, "usr", "lib", "systemd", "system", f"{unit}.d", "10-nex.conf"), r"(?m)^Slice=nex-apps\.slice$")
        dropin = read(*self.EXTRA, "usr", "lib", "systemd", "system", "docker.service.d", "10-nex.conf")
        script = search(r"(?m)^ExecStartPre=(\S+)$", dropin).group(1)
        self.assertIn("ExecStartPost=" + script, dropin)
        self.assertTrue(os.access(os.path.join(ROOT, *self.EXTRA, script.lstrip("/")), os.X_OK), script)

    @unittest.skipIf(os.name == "nt", "needs a POSIX shell")
    def test_forward_rules_are_added_once(self):
        script = os.path.join(ROOT, *self.EXTRA, "usr", "libexec", "nex", "docker-forward")
        with tempfile.TemporaryDirectory() as tmp:
            chain = os.path.join(tmp, "chain")
            # The FORWARD chain in a file: -C succeeds when the rule is there, -A appends it.
            with open(os.path.join(tmp, "iptables"), "w") as f:
                f.write('#!/bin/sh\n[ "$1" = -w ] && shift\nop=$1 chain=$2; shift 2\n[ "$chain" = FORWARD ] || exit 2\n'
                        'touch "$CHAIN"\ncase $op in\n-C) grep -qxF -- "$*" "$CHAIN" ;;\n-A) echo "$*" >> "$CHAIN" ;;\n*) exit 2 ;;\nesac\n')
            os.chmod(os.path.join(tmp, "iptables"), 0o755)
            env = dict(os.environ, PATH=tmp + os.pathsep + os.environ["PATH"], CHAIN=chain)
            want = ["-m physdev --physdev-in vnet+ -j ACCEPT", "-m physdev --physdev-out vnet+ -j ACCEPT",
                    "-m physdev --physdev-in nxb+ -j ACCEPT", "-m physdev --physdev-out nxb+ -j ACCEPT"]
            # Before Docker's first start, after it, and after a restart that kept the rules.
            docker = "-j DOCKER-USER"
            for before in ([], [docker], [docker] + want):
                with open(chain, "w") as f:
                    f.write("".join(line + "\n" for line in before))
                subprocess.run(["sh", script], env=env, check=True)
                with open(chain) as f:
                    rules = f.read().splitlines()
                self.assertEqual(rules, (before[:1] if before[:1] == [docker] else []) + want, before)


IMAGE_LINKS = {
    'controller/mkosi.extra/etc/systemd/system/systemd-boot-random-seed.service': '/dev/null',
    'initrd/usr/lib/systemd/system/initrd-fs.target.requires/nex-etc-overlay.service': '../nex-etc-overlay.service',
    'mkosi.extra/etc/systemd/system/boot.automount': '/dev/null',
    'mkosi.extra/etc/systemd/system/boot.mount': '/dev/null',
    'mkosi.extra/etc/systemd/system/efi.automount': '/dev/null',
    'mkosi.extra/etc/systemd/system/efi.mount': '/dev/null',
    'mkosi.extra/etc/systemd/system/libvirtd-tcp.socket': '/dev/null',
    'mkosi.extra/etc/systemd/system/systemd-boot-random-seed.service': '/dev/null',
    'mkosi.extra/etc/systemd/system/systemd-boot-update.service': '/dev/null',
    'mkosi.extra/etc/systemd/system/systemd-networkd-wait-online.service': '/dev/null',
    'mkosi.extra/etc/systemd/system/systemd-networkd.service': '/dev/null',
    'mkosi.extra/etc/systemd/system/systemd-networkd.socket': '/dev/null',
    'mkosi.extra/etc/systemd/system/systemd-remount-fs.service': '/dev/null',
    'mkosi.extra/etc/systemd/system/zfs-import-scan.service': '/dev/null',
    'mkosi.extra/etc/systemd/system/zfs-share.service': '/dev/null',
    'mkosi.extra/usr/lib/systemd/system/boot-complete.target.requires/nex-boot-check.service': '../nex-boot-check.service',
    'mkosi.extra/usr/lib/systemd/system/sysinit.target.wants/nex-zfs-hostid.service': '../nex-zfs-hostid.service',
    'mkosi.extra/usr/lib/systemd/system/timers.target.wants/nex-zfs-scrub.timer': '../nex-zfs-scrub.timer',
    'mkosi.extra/usr/lib/systemd/system/timers.target.wants/nex-zfs-trim.timer': '../nex-zfs-trim.timer',
}


@unittest.skipUnless(os.name == 'posix' and shutil.which('sh'), 'requires native POSIX symlinks and shell')
class ImageSourceLayoutTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.image = self.root / 'image'
        self.image.mkdir()
        shutil.copyfile(Path(ROOT) / 'image/build.sh', self.image / 'build.sh')
        (self.image / 'snapshot').write_text('20261001T000000Z\n')
        for name, target in IMAGE_LINKS.items():
            link = self.image / name
            link.parent.mkdir(parents=True, exist_ok=True)
            link.symlink_to(target)
            if target != '/dev/null':
                (link.parent / target).write_text('[Unit]\n')
        self.marker = self.root / 'docker-called'
        self.docker = self.root / 'docker'
        self.docker.write_text(f'#!/bin/sh\ntouch "{self.marker}"\nexit 77\n')
        self.docker.chmod(0o755)

    def run_build(self, step):
        return subprocess.run(['sh', str(self.image / 'build.sh'), step],
                              env={**os.environ, 'NEX_DOCKER': str(self.docker)}, text=True, capture_output=True)

    def test_all_required_links_are_checked_before_any_builder_for_both_profiles(self):
        for step in ('base', 'controller', 'all'):
            for name, target in IMAGE_LINKS.items():
                with self.subTest(step=step, link=name):
                    link = self.image / name
                    link.unlink()
                    link.write_text(target)
                    result = self.run_build(step)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertIn('required source symlink', result.stderr)
                    self.assertFalse(self.marker.exists())
                    link.unlink()
                    link.symlink_to(target)

    def test_correct_links_accept_and_missing_wrong_or_dangling_links_refuse(self):
        for step in ('base', 'controller', 'all'):
            with self.subTest(step=step):
                self.assertEqual(self.run_build(step).returncode, 77)
                self.assertTrue(self.marker.exists())
                self.marker.unlink()
        name = 'initrd/usr/lib/systemd/system/initrd-fs.target.requires/nex-etc-overlay.service'
        link = self.image / name
        link.unlink()
        self.assertEqual(self.run_build('all').returncode, 1)
        link.symlink_to('../wrong.service')
        self.assertEqual(self.run_build('all').returncode, 1)
        link.unlink()
        link.symlink_to(IMAGE_LINKS[name])
        (link.parent / IMAGE_LINKS[name]).unlink()
        self.assertEqual(self.run_build('all').returncode, 1)
        self.assertFalse(self.marker.exists())


class CorePackageBuildTest(unittest.TestCase):
    """packaging/core-local/build.py needs no appliance and pins the builder like the image."""

    def run_build(self, directory, *extra):
        stage = Path(directory)
        root = Path(ROOT)
        with tarfile.open(stage / 'source.tar.gz', 'w:gz') as archive:
            for name in ['Dockerfile', 'build-inside.sh']:
                archive.add(root / 'packaging/core-local' / name, arcname='nex-source/packaging/core-local/' + name)
        log = stage / 'docker.log'
        docker = stage / 'docker'
        docker.write_text('#!/usr/bin/python3\nimport json, sys\n'
                          f'open({str(log)!r}, "a").write(json.dumps(sys.argv[1:]) + "\\n")\n')
        docker.chmod(0o755)
        result = subprocess.run([sys.executable, str(root / 'packaging/core-local/build.py'),
                                 '--source', str(stage / 'source.tar.gz'),
                                 '--output', str(stage / 'output'), '--docker', str(docker), *extra],
                                capture_output=True, text=True)
        calls = [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []
        return result, calls

    def test_builds_from_the_source_archive_alone_and_pins_snapshot_and_epoch(self):
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_build(directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            build, run = calls
            snapshot = (Path(ROOT) / 'image/snapshot').read_text().strip()
            self.assertIn('SNAPSHOT=' + snapshot, build)
            self.assertFalse([arg for arg in run if arg.startswith('NEX_EDITION=') or arg.endswith(':/input/bundle:ro')])
            epoch = next(arg for arg in run if arg.startswith('SOURCE_DATE_EPOCH='))
            self.assertRegex(epoch, r'^SOURCE_DATE_EPOCH=\d+$')

    def test_direct_builder_retains_npm_and_compiler_downloads(self):
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_build(directory)
            self.assertEqual(result.returncode, 0, result.stderr)
            pairs = list(zip(calls[1], calls[1][1:]))
            for pair in (('-v', 'nex-build-cache:/builder-cache'),
                         ('-e', 'GOCACHE=/builder-cache/go-build'),
                         ('-e', 'npm_config_cache=/builder-cache/npm')):
                self.assertIn(pair, pairs)

    def test_the_removed_appliance_bundle_options_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            result, calls = self.run_build(directory, '--bundle', directory)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
