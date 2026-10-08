"""Local boundary tests; these are not QEMU recovery execution evidence."""

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sqlite3
import stat
import tempfile
import unittest
from unittest.mock import Mock, patch

import ci_recovery as ci


class RecoveryRunnerBoundaryTests(unittest.TestCase):
    def test_activation_failure_exports_only_fixed_phase_and_post_failure_status(self):
        bootstrap = {
            "outcome": "nonzero_exit",
            "phase": "grafana_verification",
            "attempt": 3,
            "exit_code": 1,
            "snapshot_after_failure": True,
            "http_status_only": True,
        }
        payload = {
            "result": "failed",
            "reason": "platform_observability_activate_failed",
            "bootstrap": {**bootstrap, "stderr": "private-secret", "command": ["private-secret"]},
            "readiness": {
                "last": {"grafana": {"http_status": 200, "body": "private-secret"}},
                "units": {
                    "grafana-server.service": {
                        "query_result": "timeout",
                        "Environment": "private-secret",
                    },
                    "private-secret": {"query_result": "ok"},
                },
            },
        }
        diagnostic = ci.safe_guest_diagnostic(json.dumps(payload).encode(), b"")
        self.assertEqual(diagnostic["guest_bootstrap"], bootstrap)
        self.assertEqual(diagnostic["guest_readiness"]["last"], {"grafana": {"http_status": 200}})
        self.assertEqual(
            diagnostic["guest_readiness"]["units"],
            {"grafana-server.service": {"query_result": "timeout"}},
        )
        self.assertNotIn("private-secret", json.dumps(diagnostic))

    def test_activation_marker_rejects_unknown_unbounded_and_boolean_fields(self):
        bootstrap = {
            "outcome": "nonzero_exit",
            "phase": "http_readiness",
            "attempt": 45,
            "exit_code": 1,
            "snapshot_after_failure": True,
            "http_status_only": True,
        }
        for field, values in {
            "phase": ("private-secret", ["private-secret"], None),
            "attempt": (-1, 46, True, "private-secret"),
            "exit_code": (0, -1, 256, True, "private-secret"),
        }.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    result = ci.safe_bootstrap_diagnostic({**bootstrap, field: value})
                    self.assertNotIn("phase", result)
                    self.assertNotIn("attempt", result)
                    self.assertNotIn("private-secret", json.dumps(result))
        for changes in (
            {"outcome": "private-secret"},
            {"outcome": []},
            {"snapshot_after_failure": 1},
            {"http_status_only": False},
        ):
            self.assertEqual(ci.safe_bootstrap_diagnostic({**bootstrap, **changes}), {})
        self.assertNotIn("phase", ci.safe_bootstrap_diagnostic({**bootstrap, "outcome": "timeout"}))

    def test_management_failure_preserves_only_fixed_reason_type_and_bounded_line(self):
        payload = {
            "result": "failed",
            "reason": "unexpected_effective_ssh_users",
            "error_type": "ManagementError",
            "script_line": 117,
            "command": ["wg", "private-key-material"],
            "stderr": "private-key-material",
        }
        marker = b"SUDO_CI_DIAGNOSTIC phase=management_fixture line=26 exit=1\n"
        diagnostic = ci.safe_guest_diagnostic(json.dumps(payload).encode(), marker)
        self.assertEqual(
            diagnostic,
            {
                "guest_phase": "management_fixture",
                "guest_script_line": 117,
                "guest_exit_code": 1,
                "guest_reason": "unexpected_effective_ssh_users",
                "guest_error_type": "ManagementError",
            },
        )
        self.assertNotIn("private-key-material", json.dumps(diagnostic))
        for line in (-1, 0, 10001, True, "private-key-material"):
            payload["script_line"] = line
            self.assertNotIn(
                "guest_script_line", ci.safe_guest_diagnostic(json.dumps(payload).encode(), b"")
            )

    def test_http_failure_keeps_endpoint_errno_and_service_state_without_private_fields(self):
        payload = {
            "result": "failed",
            "reason": "monitoring_http_not_ready_after_reboot",
            "transport": {
                "endpoint": "grafana",
                "error_type": "ConnectionRefusedError",
                "errno": 111,
                "url": "private-secret",
            },
            "readiness": {
                "attempts": {"grafana": 34, "private-secret": 1},
                "last": {"grafana": {"http_status": 503, "body": "private-secret"}},
                "units": {
                    "grafana-server.service": {
                        "ActiveState": "failed",
                        "SubState": "private-secret",
                        "Result": "exit-code",
                        "ExecMainStatus": "1",
                        "Password": "private-secret",
                    }
                },
            },
        }
        diagnostic = ci.safe_guest_diagnostic(json.dumps(payload).encode(), b"")
        self.assertEqual(
            diagnostic["guest_transport"],
            {"endpoint": "grafana", "error_type": "ConnectionRefusedError", "errno": 111},
        )
        self.assertEqual(diagnostic["guest_readiness"]["last"], {"grafana": {"http_status": 503}})
        self.assertEqual(
            diagnostic["guest_readiness"]["units"]["grafana-server.service"],
            {"ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "1"},
        )
        self.assertNotIn("private-secret", json.dumps(diagnostic))

    def test_power_cycle_kills_vm_then_reuses_identical_overlay_arguments(self):
        guest = object.__new__(ci.Guest)
        guest.process = Mock()
        guest.process.poll.return_value = None
        original = ["qemu", "-drive", "file=unchanged-root.qcow2"]
        guest.qemu_args = original
        events = []
        guest.process.kill.side_effect = lambda: events.append("kill")
        guest.process.wait.side_effect = lambda **_: events.append("wait")
        guest.launch = lambda: events.append("launch")
        guest.power_cycle()
        self.assertEqual(events, ["kill", "wait", "launch"])
        self.assertIs(guest.qemu_args, original)

    def test_auto_falls_back_only_after_destroying_failed_kvm_guest(self):
        failed, replacement = Mock(), Mock()
        stage, guests = {}, []
        failure = ci.HarnessFailure(
            "guest_exited_before_ssh",
            1,
            phase="qemu_boot",
            diagnostic=ci.safe_qemu_diagnostic(
                b"qemu-system-x86_64: failed to initialize kvm: Invalid argument\n"
            ),
        )
        events = []
        failed.destroy.side_effect = lambda: events.append("destroy_failed")

        def create(*args):
            events.append("create_" + args[-1])
            return failed if args[-1] == "kvm" else replacement

        with (
            patch.object(ci, "Guest", side_effect=create),
            patch.object(ci, "prepare", side_effect=[failure, {"virt": "qemu"}]),
        ):
            result = ci.prepare_guest(
                "B",
                None,
                None,
                None,
                "kvm",
                True,
                guests,
                None,
                None,
                "a" * 40,
                "private-password",
                stage,
            )
        self.assertIs(result, replacement)
        self.assertEqual(events, ["create_kvm", "destroy_failed", "create_tcg"])
        self.assertEqual(stage["accelerator"], "tcg")
        self.assertEqual([v["result"] for v in stage["boot_attempts"]], ["failed", "passed"])
        self.assertEqual(
            stage["boot_attempts"][0]["diagnostic"],
            {
                "reason": "guest_exited_before_ssh",
                "exit_code": 1,
                "phase": "qemu_boot",
                "qemu_reason": "kvm_initialization_failed",
                "qemu_kvm_category": "invalid_argument",
            },
        )
        self.assertNotIn("private-password", json.dumps(stage))

    def test_explicit_kvm_and_application_errors_never_fall_back(self):
        cases = [
            (
                False,
                ci.HarnessFailure(
                    "guest_exited_before_ssh",
                    1,
                    diagnostic=ci.safe_qemu_diagnostic(
                        b"qemu-system-x86_64: failed to initialize kvm: Invalid argument\n"
                    ),
                ),
            ),
            (True, ci.HarnessFailure("guest_command_failed", 1, phase="guest_setup")),
        ]
        for automatic, failure in cases:
            with (
                patch.object(ci, "Guest") as constructor,
                patch.object(ci, "prepare", side_effect=failure),
            ):
                with self.assertRaises(ci.HarnessFailure):
                    ci.prepare_guest(
                        "B",
                        None,
                        None,
                        None,
                        "kvm",
                        automatic,
                        [],
                        None,
                        None,
                        "a" * 40,
                        "private-password",
                        {},
                    )
                self.assertEqual(constructor.call_count, 1)
                constructor.return_value.destroy.assert_not_called()

    def test_forwarded_ports_are_distinct_while_reserved_together(self):
        ssh, https = ci.free_ports()
        self.assertGreater(ssh, 0)
        self.assertGreater(https, 0)
        self.assertNotEqual(ssh, https)

    def test_qemu_failure_reports_only_fixed_reason(self):
        examples = (
            (b"private/path: Could not set up host forwarding rule private", "host_forward_failed"),
            (b'private/path: Failed to get "write" lock', "image_lock_failed"),
            (b"private/path: Cannot allocate memory", "memory_allocation_failed"),
            (b"private-value not a known message", "unclassified_startup_error"),
        )
        for raw, reason in examples:
            self.assertEqual(ci.safe_qemu_diagnostic(raw), {"qemu_reason": reason})
            self.assertNotIn("private", json.dumps(ci.safe_qemu_diagnostic(raw)))

    def test_kvm_initialization_category_requires_an_exact_known_suffix(self):
        messages = (
            (b"Permission denied", "permission_denied"),
            (b"Operation not permitted", "operation_not_permitted"),
            (b"Device or resource busy", "device_busy"),
            (b"Invalid argument", "invalid_argument"),
            (b"Operation not supported", "not_supported"),
            (b"Not supported", "not_supported"),
        )
        for suffix, category in messages:
            for prefix in (b"", b"qemu-system-x86_64: "):
                for ending in (b"", b"\n", b"\r\n"):
                    with self.subTest(suffix=suffix, prefix=prefix, ending=ending):
                        raw = (
                            b"private-path /runner/secret-key private-command --password=secret\n"
                            + prefix
                            + b"failed to initialize kvm: "
                            + suffix
                            + ending
                        )
                        self.assertEqual(
                            ci.safe_qemu_diagnostic(raw),
                            {
                                "qemu_reason": "kvm_initialization_failed",
                                "qemu_kvm_category": category,
                            },
                        )

    def test_kvm_initialization_category_rejects_unrelated_or_private_text(self):
        messages = (
            b"qemu-system-x86_64: failed to initialize kvm",
            b"failed to initialize kvm: private-secret",
            b"failed to initialize kvm: Permission denied private-secret",
            b"failed to initialize kvm: Permission denied: /private-secret/key",
            b"failed to initialize kvm: Permission denied (13)",
            b"failed to initialize kvm: 13",
            b"failed to initialize kvm: Invalid argument (-22)",
            b"failed to initialize kvm: Permission denied\x00private-secret",
            b"failed to initialize kvm: Permission denied\rprivate-secret",
            b"failed to initialize kvm: private-secret\nPermission denied",
            b"failed to initialize kvm:\nPermission denied",
            b"private-secret: failed to initialize kvm: Permission denied",
            b"qemu-system-x86_64: -drive private-secret: failed to initialize kvm: Permission denied",
            b"qemu-system-x86_64: failed to initialize kvm: Permission denied ",
            b"qemu-system-x86_64: failed to initialize kvm: Not supported yet",
        )
        for raw in messages:
            with self.subTest(raw=raw):
                self.assertEqual(
                    ci.safe_qemu_diagnostic(raw), {"qemu_reason": "kvm_initialization_failed"}
                )

    def test_kvm_initialization_category_preserves_input_bound_and_reason_priority(self):
        message = b"qemu-system-x86_64: failed to initialize kvm: Permission denied"
        # The private suffix is beyond the capped read; the apparent match is incomplete.
        padding = b"x" * (65536 - len(message) - 1) + b"\n"
        self.assertEqual(
            ci.safe_qemu_diagnostic(padding + message + b" private-secret"),
            {"qemu_reason": "kvm_initialization_failed"},
        )
        self.assertEqual(
            ci.safe_qemu_diagnostic(b"x" * 65536 + b"\n" + message),
            {"qemu_reason": "unclassified_startup_error"},
        )
        self.assertEqual(
            ci.safe_qemu_diagnostic(message + b"\n" + b"x" * 65536),
            {"qemu_reason": "kvm_initialization_failed", "qemu_kvm_category": "permission_denied"},
        )
        self.assertEqual(
            ci.safe_qemu_diagnostic(b"Cannot allocate memory\n" + message + b"\n"),
            {"qemu_reason": "memory_allocation_failed"},
        )

    @unittest.skipUnless(os.name == "posix", "SQLite creation modes require POSIX")
    def test_initial_sqlite_mode_matches_api_unit_umask(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "state.sqlite3"
            previous = os.umask(0o027)
            try:
                with contextlib.closing(sqlite3.connect(path)) as database:
                    database.execute("CREATE TABLE example (id INTEGER PRIMARY KEY)")
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
            finally:
                os.umask(previous)

    def test_failed_child_output_and_arguments_are_not_disclosed(self):
        result = subprocess.CompletedProcess(
            ["tool", "private-value"], 9, b"private-value", b"private-value"
        )
        with patch.object(ci.subprocess, "run", return_value=result):
            with self.assertRaisesRegex(RuntimeError, "^subprocess_failed_9$"):
                ci.command(["tool", "private-value"])

    def test_requires_disposable_runner_before_any_command(self):
        with patch.dict(ci.os.environ, {}, clear=True), patch.object(ci, "command") as child:
            with self.assertRaisesRegex(RuntimeError, "disposable_linux"):
                ci.run(Mock())
            child.assert_not_called()

    def test_https_authentication_stays_on_forwarded_loopback_and_stdin(self):
        commit = "a" * 40
        payload = {"version": {"commit": commit}, "packages": [None] * 6, "releases": [None] * 9}
        calls = []

        def execute(args, **kwargs):
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(
                args, 0, b"401" if len(calls) == 1 else json.dumps(payload).encode(), b""
            )

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "ca-B.pem").write_text("public test certificate")
            guest = Mock(name="guest")
            guest.name, guest.https_port = "B", 23443
            with patch.object(ci, "command", side_effect=execute):
                result = ci.https_check(guest, "secret-fixture-password", root, commit)
        self.assertTrue(result["tls_verified_with_temporary_ca"])
        for args, _ in calls:
            self.assertIn("dev.sudo.kevin.moe:443:127.0.0.1:23443", args)
            self.assertNotIn("--insecure", args)
            self.assertNotIn("secret-fixture-password", " ".join(args))
        self.assertIn(b"secret-fixture-password", calls[1][1]["input"])

    def test_unprotected_https_fails_closed(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "ca-B.pem").write_text("certificate")
            guest = Mock()
            guest.name, guest.https_port = "B", 23443
            with patch.object(
                ci, "command", return_value=subprocess.CompletedProcess([], 0, b"200", b"")
            ):
                with self.assertRaisesRegex(RuntimeError, "authentication_boundary"):
                    ci.https_check(guest, "private-password", root, "a" * 40)

    def test_guest_cleanup_cannot_delete_arbitrary_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "unrelated"
            path.mkdir()
            protected = path / "keep.txt"
            protected.write_text("keep")
            guest = object.__new__(ci.Guest)
            guest.work, guest.process = path, None
            with self.assertRaisesRegex(RuntimeError, "cleanup_path"):
                guest.destroy()
            self.assertTrue(protected.exists())

    def test_failed_stage_evidence_contains_no_exception_text(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            recorder = ci.Rehearsal(root, root)
            with contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(RuntimeError):
                    with recorder.stage("test"):
                        raise RuntimeError("private-value-not-for-evidence")
            report = (root / "recovery-result.json").read_text()
            self.assertNotIn("private-value", report)
            self.assertEqual(json.loads(report)["result"], "failed")

    def test_age_negatives_reach_authentication_with_recomputed_digest(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            original = bytes(range(256))
            (root / "backup.age").write_bytes(original)
            guest = Mock()
            guest.execute.return_value = subprocess.CompletedProcess(
                [],
                1,
                json.dumps(
                    {"operation": "restore", "result": "failed", "reason": "age_operation_failed"}
                ).encode(),
                b"",
            )

            def create_wrong_key(arguments):
                Path(arguments[-1]).write_text("temporary test key")

            with patch.object(ci, "command", side_effect=create_wrong_key):
                result = ci.negative_restore_checks(guest, root, "a" * 40, "b" * 64)
            self.assertEqual(len(result), 2)
            restores = [
                call.args[0] for call in guest.execute.call_args_list if "restore" in call.args[0]
            ]
            altered = (root / "tampered.age").read_bytes()
            self.assertNotEqual(altered, original)
            self.assertEqual(restores[0][restores[0].index("--expected-sha256") + 1], "b" * 64)
            self.assertEqual(
                restores[1][restores[1].index("--expected-sha256") + 1],
                ci.hashlib.sha256(altered).hexdigest(),
            )

    def test_transport_failure_is_not_accepted_as_age_rejection(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "backup.age").write_bytes(b"x" * 256)
            guest = Mock()
            guest.execute.return_value = subprocess.CompletedProcess(
                [],
                255,
                json.dumps(
                    {"operation": "restore", "result": "failed", "reason": "age_operation_failed"}
                ).encode(),
                b"",
            )
            with patch.object(
                ci,
                "command",
                side_effect=lambda arguments: Path(arguments[-1]).write_text("test key"),
            ):
                with self.assertRaisesRegex(RuntimeError, "did_not_fail_at_age"):
                    ci.negative_restore_checks(guest, root, "a" * 40, "b" * 64)

    def test_guest_error_reports_only_structured_safe_fields(self):
        result = ci.safe_guest_diagnostic(
            b"raw private command output",
            b"private stderr\nSUDO_CI_DIAGNOSTIC phase=package_install line=37 exit=100\nprivate trailing data\n",
        )
        self.assertEqual(
            result,
            {"guest_phase": "package_install", "guest_script_line": 37, "guest_exit_code": 100},
        )
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(
            ci.safe_guest_diagnostic(b"", b"SUDO_CI_DIAGNOSTIC phase=/private/key line=1 exit=1"),
            {},
        )
        result = ci.safe_guest_diagnostic(
            json.dumps(
                {
                    "result": "failed",
                    "reason": "platform_validation_failed",
                    "error_type": "ValueError",
                    "script_line": 123,
                    "private_stderr": "secret value",
                }
            ).encode(),
            b"private stderr",
        )
        self.assertEqual(
            result,
            {
                "guest_reason": "platform_validation_failed",
                "guest_error_type": "ValueError",
                "guest_script_line": 123,
            },
        )
        self.assertNotIn("secret", json.dumps(result))

    def test_storage_failure_diagnostics_allow_only_bounded_anonymous_capacity(self):
        def diagnostic(storage):
            return ci.safe_guest_diagnostic(
                json.dumps(
                    {
                        "result": "failed",
                        "reason": "platform_image_not_reserved",
                        "storage": storage,
                    }
                ).encode(),
                b"private raw stderr",
            )

        allowed = {
            "image": "iso",
            "expected_bytes": 4096,
            "logical_bytes": 4096,
            "allocated_bytes": 3584,
        }
        self.assertEqual(
            diagnostic({**allowed, "private_path": "/private/key", "secret": "password"}),
            {"guest_reason": "platform_image_not_reserved", "guest_storage": allowed},
        )
        for changes in (
            {"image": "/private/key"},
            {"allocated_bytes": -1},
            {"allocated_bytes": True},
            {"allocated_bytes": "secret"},
            {"expected_bytes": 65 * 1024**3},
        ):
            self.assertNotIn("guest_storage", diagnostic({**allowed, **changes}))

    def test_cloud_init_host_keys_use_schema_valid_configuration(self):
        with tempfile.TemporaryDirectory(prefix="sudo-recovery-") as folder:
            root = Path(folder)
            base, key = root / "base.qcow2", root / "ssh-key"
            base.write_bytes(b"base")
            key.write_text("fixture private client key")
            key.with_suffix(".pub").write_text("ssh-ed25519 fixture-client")

            def prepare_command(arguments, **_):
                if arguments[0] == "ssh-keygen":
                    target = Path(arguments[-1])
                    target.write_text("fixture private host key")
                    target.with_suffix(".pub").write_text("ssh-ed25519 fixture-host")
                return subprocess.CompletedProcess(arguments, 0, b"", b"")

            def process(*_, **kwargs):
                kwargs["stderr"].close()
                return Mock()

            with (
                patch.object(ci, "command", side_effect=prepare_command),
                patch.object(ci.subprocess, "Popen", side_effect=process),
            ):
                guest = ci.Guest("A", root, base, key, "tcg")
            config = json.loads((guest.work / "user-data").read_text().split("\n", 1)[1])
            # Explicitly override the image default: True rewrites /etc/hosts
            # at every boot and removes the guest-managed HTTPS loopback pin.
            self.assertIs(config["manage_etc_hosts"], False)
            # Cloud-init 25.1.4 requires >=1 item if ssh_genkeytypes is given;
            # provided ssh_keys already disables independent key generation.
            self.assertTrue("ssh_genkeytypes" not in config or len(config["ssh_genkeytypes"]) >= 1)
            self.assertTrue(config["ssh_deletekeys"])
            self.assertEqual(config["ssh_keys"]["ed25519_public"], "ssh-ed25519 fixture-host")
            self.assertIn("HostKeyAlgorithms=ssh-ed25519", guest.ssh())


if __name__ == "__main__":
    unittest.main()
