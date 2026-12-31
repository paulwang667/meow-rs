"""Check offline input boundaries without invoking Docker or Virtualization.framework."""
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from linux import run


class LinuxPreparation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.cache = self.base / "cache"
        (self.cache / "pkgs").mkdir(parents=True)
        self.kit = self.base / "kit"
        self.kit.write_bytes(b"offline-kit")
        self.args = SimpleNamespace(cache=self.cache, kit=self.kit, mode="docker")
        pins = []
        for name in ("root.tgz", "pkgs/python3.apk", "pkgs/linux-virt-test.apk"):
            path = self.cache / name
            path.write_text(name)
            pins.append(f"{run.standby.sha(path)}  {name}")
        (self.base / "alpine.sha256").write_text("\n".join(pins))
        for key, value in (("SOURCE", self.base), ("ARCHIVE", run.standby.sha(self.kit))):
            handle = patch.object(run, key, value)
            handle.start()
            self.addCleanup(handle.stop)

    def test_only_pinned_inputs_enter_build_context(self):
        (self.cache / "pkgs/private.key").write_text("excluded")
        (self.cache / "pkgs/extra.apk").write_text("excluded")
        ctx = run.stage(self.base, self.args)
        self.assertEqual({str(p.relative_to(ctx)) for p in ctx.rglob("*") if p.is_file()},
                         {"alpine.tar.gz", "pkgs/python3.apk", "linux-x86_64.tar.gz"})
        self.assertFalse((self.base / "kernel.apk").exists())

    def test_modified_kit_rejected_before_extract(self):
        self.kit.write_text("changed")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            run.stage(self.base, self.args)

    def test_modified_vm_kernel_rejected(self):
        self.args.mode = "vm"
        (self.cache / "pkgs/linux-virt-test.apk").write_text("changed")
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            run.stage(self.base, self.args)

    def test_remote_engine_rejected_before_build(self):
        with patch.object(run.subprocess, "check_output", return_value="ssh://remote"), \
                patch.object(run.subprocess, "run") as invoke:
            with self.assertRaisesRegex(ValueError, "local Docker Desktop"):
                run.docker(self.base)
            invoke.assert_not_called()
