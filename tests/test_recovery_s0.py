# SPDX-License-Identifier: AGPL-3.0-only
"""Offline tests for the recovery_s0 integration probes."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from _support import load_module

recovery_s0 = load_module("tests/integration/recovery_s0.py")
CONSOLIDATE = load_module("tests/integration/recovery_s0_consolidate.py")


class ExactMountValidationTests(unittest.TestCase):
    def test_domain_type_is_limited_to_supported_lab_modes(self):
        self.assertEqual(recovery_s0.configured_domain_type("kvm"), "kvm")
        self.assertEqual(recovery_s0.configured_domain_type("qemu"), "qemu")
        with self.assertRaises(ValueError):
            recovery_s0.configured_domain_type("xen")

    def test_apparmor_evidence_requires_this_domain_in_enforce_mode(self):
        domain_uuid = "b595bb0b-f453-4eef-a89c-8ae2fae0d554"
        self.assertEqual(
            recovery_s0.require_enforcing_domain_profile(
                f"libvirt-{domain_uuid} (enforce)\n", domain_uuid),
            f"libvirt-{domain_uuid} (enforce)")
        for context in (f"libvirt-{domain_uuid} (complain)",
                        "unconfined", f"libvirt-{domain_uuid}-other (enforce)",
                        f"libvirt-{domain_uuid} other (enforce)"):
            with self.subTest(context=context), self.assertRaises(RuntimeError):
                recovery_s0.require_enforcing_domain_profile(context, domain_uuid)

    def test_snapshot_delete_flags_distinguish_active_from_explicit_false(self):
        self.assertEqual(recovery_s0.snapshot_delete_flags(
            "<domainsnapshot><snapshotDeleteInProgress>true</snapshotDeleteInProgress></domainsnapshot>"),
            [{"tag": "snapshotDeleteInProgress", "value": "true"}])
        self.assertEqual(recovery_s0.snapshot_delete_flags(
            "<domainsnapshot><snapshotDeleteInProgress>false</snapshotDeleteInProgress></domainsnapshot>"),
            [])
        self.assertEqual(recovery_s0.snapshot_delete_flags("<domainsnapshot/>"), [])

    def test_delete_apparmor_gate_requires_a_process_observed_during_delete(self):
        self.assertTrue(recovery_s0.delete_apparmor_context_observed(
            {"qemu_process_context": {"required": False, "observed": False}}))
        self.assertTrue(recovery_s0.delete_apparmor_context_observed(
            {"qemu_process_context": {"required": True, "observed": True}}))
        self.assertFalse(recovery_s0.delete_apparmor_context_observed(
            {"qemu_process_context": {"required": True, "observed": False}}))
        self.assertEqual(
            recovery_s0.delete_apparmor_context_status(
                {"qemu_process_context": {"required": False, "observed": False}}),
            {"required": False, "observed": False, "verified": None})
        self.assertEqual(
            recovery_s0.delete_apparmor_context_status(
                {"qemu_process_context": {"required": True, "observed": True}}),
            {"required": True, "observed": True, "verified": True})

    def test_chain_usage_counts_unique_images_and_actual_bytes(self):
        self.assertEqual(
            recovery_s0.chain_usage([
                {"filename": "/scratch/head.qcow2", "actual-size": 120},
                {"filename": "/scratch/base.qcow2", "actual-size": 80},
                {"filename": "/scratch/base.qcow2", "actual-size": 80},
            ]),
            {"image_count": 2, "actual_bytes": 200})

    def test_accepts_exact_target_type_and_source(self):
        self.assertEqual(
            recovery_s0.require_exact_mount(
                "/mnt/scratch nfs4 192.0.2.10:/exports/scratch\n",
                "/mnt/scratch", "nfs4", "192.0.2.10:/exports/scratch"),
            ["/mnt/scratch", "nfs4", "192.0.2.10:/exports/scratch"])

    def test_rejects_another_target_even_with_matching_type_and_source(self):
        with self.assertRaises(RuntimeError):
            recovery_s0.require_exact_mount(
                "/mnt/other nfs4 192.0.2.10:/exports/scratch\n",
                "/mnt/scratch", "nfs4", "192.0.2.10:/exports/scratch")

    def test_rejects_mismatched_type_or_source(self):
        for observed in ("/mnt/scratch cifs //192.0.2.10/share\n",
                         "/mnt/scratch nfs4 192.0.2.10:/exports/other\n"):
            with self.subTest(observed=observed), self.assertRaises(RuntimeError):
                recovery_s0.require_exact_mount(
                    observed, "/mnt/scratch", "nfs4", "192.0.2.10:/exports/scratch")

    def test_iscsi_attachment_must_match_target_and_mounted_device(self):
        output = """Target: iqn.example:scratch (non-flash)
  Attached SCSI devices:
    Attached scsi disk sda\t\tState: running
Target: iqn.example:other
  Attached SCSI devices:
    Attached scsi disk sdb State: running
"""
        recovery_s0.require_iscsi_attachment(output, "iqn.example:scratch", "/dev/sda")
        with self.assertRaises(RuntimeError):
            recovery_s0.require_iscsi_attachment(output, "iqn.example:scratch", "/dev/sdb")
        with self.assertRaises(RuntimeError):
            recovery_s0.require_iscsi_attachment(output, "iqn.example:missing", "/dev/sda")

    def test_snapshot_marker_source_comes_from_saved_domain(self):
        saved, post_point = recovery_s0.snapshot_disk_paths("""<domainsnapshot>
          <disks><disk name='vda' snapshot='external'><source file='/scratch/next.qcow2'/></disk></disks>
          <domain><devices><disk device='disk'><source file='/scratch/point.qcow2'/><target dev='vda'/></disk></devices></domain>
        </domainsnapshot>""")
        self.assertEqual(saved, {"vda": "/scratch/point.qcow2"})
        self.assertEqual(post_point, {"vda": "/scratch/next.qcow2"})

    def test_revert_overlay_suffix_must_be_a_canonical_uuid(self):
        value = "b595bb0b-f453-4eef-a89c-8ae2fae0d554"
        self.assertEqual(recovery_s0.revert_overlay_uuid(f"/scratch/disk-0.{value}"), value)
        for path in ("/scratch/disk-0.1790307311", f"/scratch/disk-0.{value.upper()}"):
            with self.subTest(path=path), self.assertRaises(RuntimeError):
                recovery_s0.revert_overlay_uuid(path)


class RecoveryS0ConsolidateTests(unittest.TestCase):
    def remote_namespace(self):
        config = {"image_root": "/var/lib/libvirt/images/nex-recovery-s0-consolidate",
                  "work": "/var/lib/libvirt/images/nex-recovery-s0-consolidate/test-domain",
                  "domain": "test-domain", "mode": "normal", "sentinel": CONSOLIDATE.SENTINEL,
                  "storage_observation": {"requested_root": "/var/lib/libvirt/images/nex-recovery-s0-consolidate",
                                          "validation": "local-default"},
                  "allowed_storage_roots": ["/var/lib/libvirt/images/nex-recovery-s0-consolidate"],
                  "boundary_timeout_seconds": 10, "bandwidth_mib": 1,
                  "run_campaign": False}
        source = CONSOLIDATE.build_remote_payload(
            CONSOLIDATE.native_helper_source(), config,
            "def verify_candidate():\n    return {}\n")
        namespace: dict[str, Any] = {"__name__": "recovery_s0_consolidate_remote_test"}
        exec(compile(source, "recovery_s0_consolidate_remote.py", "exec"), namespace)
        return namespace

    def test_marker_overwrite_and_final_data_mapping_are_explicit(self):
        namespace = self.remote_namespace()
        values = {
            "base": {"marker": 0x10, "payload": 0x50, "offset": 16, "length": 4},
            "point-a": {"marker": 0x20, "payload": 0x60, "offset": 32, "length": 80},
            "point-b": {"marker": 0x30, "payload": 0x70, "offset": 8, "length": 4},
            "point-c": {"marker": 0x40, "payload": 0x80, "offset": 112, "length": 4},
            "current": {"marker": 0x50, "payload": 0x90, "offset": 120, "length": 4},
        }
        namespace.update({"targets": ["vda"], "D": {"vda": "D"}, "B": {"vda": "B"},
                          "C": {"vda": "C"}, "result": {"values": values}})
        observed = []

        def read(path, marker, payload, offset, length):
            observed.append((path, marker, payload, offset, length))
            return {"ok": True}

        namespace["read_extent"] = read
        final = namespace["verify_final_data"]()
        self.assertEqual([row[0] for row in observed], ["D", "B", "B", "C", "C"])
        self.assertEqual([row[1] for row in observed], [0x20, 0x30, 0x30, 0x50, 0x50])
        self.assertTrue(namespace["read_rows_ok"](final["vda"]))
        self.assertFalse(namespace["read_rows_ok"]({"baseline": {"ok": False}}))

    def test_chain_shape_requires_list_and_reads_filename_entries(self):
        namespace = self.remote_namespace()
        images = [{"filename": "/fixture/C"}, {"filename": "/fixture/B"},
                  {"filename": "/fixture/D"}]
        self.assertEqual(namespace["chain_filenames"](images),
                         ["/fixture/C", "/fixture/B", "/fixture/D"])
        observation = {"command": ["qemu-img", "info"], "images": images}
        self.assertEqual(namespace["observed_chain_filenames"](observation),
                         ["/fixture/C", "/fixture/B", "/fixture/D"])
        with self.assertRaisesRegex(RuntimeError, "not a list"):
            namespace["chain_filenames"](observation)
        with self.assertRaisesRegex(RuntimeError, "missing its image list"):
            namespace["observed_chain_filenames"]({"images": {"filename": "/fixture/C"}})

    def test_qemu_chain_observer_uses_snapshot_sources_and_marks_only_unreferenced_stale_postpoint(self):
        namespace = self.remote_namespace()
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            paths = {name: work / name for name in
                     ("base", "a", "b", "saved-c", "current")}
            for path in paths.values():
                path.write_bytes(b"fixture")
            missing = work / "abandoned-c-post.qcow2"

            def snapshot_xml(label, saved, post, revert=None):
                revert_xml = (f"<revertdisks><disk name='vda'><source file='{revert}'/>"
                              "</disk></revertdisks>" if revert else "")
                return (f"<domainsnapshot><name>{label}</name><domain><devices>"
                        f"<disk device='disk'><source file='{saved}'/><target dev='vda'/></disk>"
                        f"</devices></domain><disks><disk name='vda'><source file='{post}'/>"
                        f"</disk></disks>{revert_xml}</domainsnapshot>")

            docs = {
                "labels": ["point-a", "point-b", "point-c"],
                "current": "point-b",
                "xml": {
                    "point-a": snapshot_xml("point-a", paths["base"], paths["a"]),
                    "point-b": snapshot_xml("point-b", paths["a"], paths["b"]),
                    "point-c": snapshot_xml("point-c", paths["saved-c"], missing),
                },
            }
            observed_commands = []

            def fake_run(*args, **_kwargs):
                observed_commands.append(args)
                return SimpleNamespace(returncode=0, stdout=json.dumps(
                    [{"filename": str(args[-1])}]), stderr="")

            namespace.update({"targets": ["vda"], "name": "fixture",
                              "D": {"vda": str(paths["base"])},
                              "snapshot_docs": lambda: docs,
                              "source_paths": lambda *_args: {"vda": str(paths["b"])},
                              "run": fake_run})
            observed = namespace["qemu_chains"]()
            self.assertTrue(all("--force-share" in command for command in observed_commands))
            self.assertEqual(observed["vda"]["snapshots"]["point-c"]["post"], {
                "head": str(missing), "state": "absent-unreferenced-postpoint"})
            classify = namespace["snapshot_postpoint_state"]
            self.assertEqual(classify(observed["vda"]["snapshots"]["point-a"]["post"]),
                             "present")
            self.assertEqual(classify(observed["vda"]["snapshots"]["point-c"]["post"]),
                             "absent-unreferenced-postpoint")
            self.assertEqual(observed["vda"]["current"]["head"], str(paths["b"]))

            docs["xml"]["point-c"] = snapshot_xml(
                "point-c", missing, missing, revert=missing)
            with self.assertRaisesRegex(RuntimeError, "referenced qemu-img chain head is missing"):
                namespace["qemu_chains"]()

    def test_snapshot_postpoint_refuses_incomplete_observations(self):
        classify = self.remote_namespace()["snapshot_postpoint_state"]
        with self.assertRaisesRegex(RuntimeError, "observation is incomplete"):
            classify({"head": "/fixture/post.qcow2", "images": []})

    def test_branch_command_reply_is_checkpointed_before_chain_observation(self):
        namespace = self.remote_namespace()
        with tempfile.TemporaryDirectory() as temporary:
            report = Path(temporary) / "result.json"
            namespace.update({"result": {"steps": []}, "REPORT": report})
            record = namespace["record_branch_commit_reply"](
                "vda", ["blockcommit", "fixture", "vda"],
                SimpleNamespace(returncode=0, stdout="Commit complete", stderr=""))
            self.assertEqual(record["returncode"], 0)
            saved = json.loads(report.read_text())
            self.assertEqual(saved["steps"], ["branch-blockcommit-vda-command-returned"])
            self.assertEqual(saved["branch_commits"]["vda"]["stdout"], "Commit complete")

    def test_terminal_job_gate_requires_all_native_observations(self):
        namespace = self.remote_namespace()
        empty = {"ok": True, "return": []}
        persisted = {"exists": True, "active": False, "count": 0}
        self.assertTrue(namespace["jobs_are_clear"]("none", True, empty, empty, persisted))
        self.assertFalse(namespace["jobs_are_clear"]("unknown", True, empty, empty, persisted))
        self.assertFalse(namespace["jobs_are_clear"]("none", True,
                                                       {"ok": False, "return": None}, empty, persisted))
        self.assertFalse(namespace["jobs_are_clear"]("none", True, empty, empty,
                                                       {"exists": False, "active": None, "count": None}))

    def test_reopen_verification_collects_qmp_without_shadowing_query_function(self):
        namespace = self.remote_namespace()
        calls = []

        def fake_virsh(*args, **kwargs):
            calls.append(args)
            if args[:1] == ("domuuid",):
                return SimpleNamespace(stdout="fixture-uuid\n")
            if args[:1] == ("dumpxml",):
                return SimpleNamespace(stdout="<domain><name>fixture</name></domain>")
            if args[:1] == ("domstate",):
                return SimpleNamespace(stdout="running\n")
            raise AssertionError(args)

        namespace["virsh"] = fake_virsh
        namespace["qmp"] = lambda query: {"ok": True, "return": []}
        namespace["qemu_chains"] = lambda: {"vda": {"images": []}}
        observed = namespace["verify_reopen"]("fixture", "fixture-uuid", ["/invalid-A"])
        self.assertEqual(observed["state"], "running")
        self.assertEqual(len(observed["qmp"]), 4)
        self.assertEqual(len(calls), 3)
        namespace["virsh"] = lambda *args, **kwargs: SimpleNamespace(
            stdout="fixture-uuid\n" if args[:1] == ("domuuid",) else
            "<domain>/invalid-A</domain>" if args[:1] == ("dumpxml",) else "running\n")
        with self.assertRaisesRegex(RuntimeError, "still refers to invalidated A"):
            namespace["verify_reopen"]("fixture", "fixture-uuid", ["/invalid-A"])

    def test_system_guest_remote_payload_defines_midcommit_helpers_without_interrupt_campaign(self):
        namespace = self.remote_namespace()
        self.assertTrue(namespace["active_blockjob"]("Block Commit: [ 25.39 %]"))
        self.assertTrue(namespace["active_blockjob"]("Active Block Commit: [100.00 %]"))
        self.assertFalse(namespace["active_blockjob"]("No current block job for vda"))
        self.assertTrue(namespace["sys"].version_info)

    def test_branch_mode_remote_payload_is_bounded_to_public_metadata_delete(self):
        namespace = self.remote_namespace()
        self.assertTrue(callable(namespace["run_branch_fixture"]))
        self.assertEqual(namespace["CONFIG"]["mode"], "normal")
        branch_config = dict(namespace["CONSOLIDATE_CONFIG"], mode="branch", run_campaign=False)
        branch_payload = CONSOLIDATE.build_remote_payload(
            CONSOLIDATE.native_helper_source(), branch_config,
            "def verify_candidate():\n    return {'version_match': True}\n")
        branch_namespace: dict[str, Any] = {"__name__": "branch_payload_test"}
        exec(compile(branch_payload, "branch_payload_test.py", "exec"), branch_namespace)
        self.assertEqual(branch_namespace["CONFIG"]["mode"], "branch")
        self.assertTrue(callable(branch_namespace["snapshot_postpoint_state"]))
        start = CONSOLIDATE.REMOTE_CAMPAIGN.index("def run_branch_fixture():")
        end = CONSOLIDATE.REMOTE_CAMPAIGN.index("def run_fixture():", start)
        branch_source = CONSOLIDATE.REMOTE_CAMPAIGN[start:end]
        reopen_source = branch_source.split('reopened = {"uuid"', 1)[1].split(
            'if reopened["uuid"]', 1)[0]
        self.assertIn('"chains": qemu_chains()', reopen_source)
        self.assertNotIn('"chains": current_chains()', reopen_source)
        self.assertIn('"snapshot-delete", name, "point-a", "--metadata"', branch_source)
        self.assertNotIn('"snapshot-delete", name, check=False', branch_source)
        self.assertIn('"rebase", "-u"', branch_source)
        self.assertIn("branch_before_commit", branch_source)
        self.assertIn("snapshot_delete_flags", branch_source)

    def test_rebase_targets_must_be_unique_files_in_the_exact_fixture(self):
        namespace = self.remote_namespace()
        with tempfile.TemporaryDirectory() as temporary:
            work = Path(temporary)
            namespace["work"] = work
            inside = work / "image.qcow2"
            inside.write_bytes(b"fixture")
            self.assertEqual(namespace["require_fixture_file"](str(inside)), inside)
            outside = work.parent / f"{work.name}-outside.qcow2"
            outside.write_bytes(b"external")
            link = work / "link.qcow2"
            link.symlink_to(outside)
            hardlink = work / "hardlink.qcow2"
            os.link(inside, hardlink)
            try:
                with self.assertRaisesRegex(RuntimeError, "exact fixture directory"):
                    namespace["require_fixture_file"](str(outside))
                with self.assertRaisesRegex(RuntimeError, "exact fixture directory"):
                    namespace["require_fixture_file"](str(link))
                with self.assertRaisesRegex(RuntimeError, "exact fixture directory"):
                    namespace["require_fixture_file"](str(inside))
            finally:
                outside.unlink()

    def test_global_reference_parser_includes_media_unknown_devices_backing_and_revert_sources(self):
        namespace = self.remote_namespace()
        xml = """<domain><devices>
          <disk device='disk'><source file='/fixture/head.qcow2'/><backingStore><source file='/fixture/base.qcow2'/></backingStore><target dev='vda'/></disk>
          <disk device='cdrom'><source file='/fixture/install.iso'/><target dev='sda'/></disk>
          <disk device='future-writable'><source file='/fixture/other.qcow2'/><target dev='vdz'/></disk>
        </devices><snapshots><snapshot><revertdisks>
          <disk name='vdb'><source file='/fixture/revert.qcow2'/></disk>
        </revertdisks></snapshot></snapshots></domain>"""
        sources = namespace["disk_file_sources"](xml)
        self.assertIn(("vda", "/fixture/head.qcow2"), sources)
        self.assertIn(("vda", "/fixture/base.qcow2"), sources)
        self.assertIn(("vdb", "/fixture/revert.qcow2"), sources)
        self.assertIn(("sda", "/fixture/install.iso"), sources)
        self.assertIn(("vdz", "/fixture/other.qcow2"), sources)
        self.assertEqual(namespace["require_stopped_foreign_domain"]("other", "shut off\n"),
                         "shut off")
        for state in ("running", "paused", "unknown"):
            with self.assertRaisesRegex(RuntimeError, "refusing A-top unlink"):
                namespace["require_stopped_foreign_domain"]("other", state)


if __name__ == "__main__":
    unittest.main()
