#!/usr/bin/env python3
"""Unit tests for roles/bootloader/files/update-bootloader.sh."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = (
    REPO_ROOT / "roles" / "bootloader" / "files" / "update-bootloader.sh"
)


class TestUpdateBootloader(unittest.TestCase):
    """Tests for update-bootloader.sh architecture dispatch and EFI copies."""

    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="ubl-test-"))
        self.mock_bin = self.tmp / "bin"
        self.mock_bin.mkdir()
        self.esp_dir = self.tmp / "esp" / "EFI" / "BOOT"
        self.sd_dir = self.tmp / "systemd-boot"
        self.shim_dir = self.tmp / "shim"
        self.sd_dir.mkdir()
        self.shim_dir.mkdir()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_script(self, machine: str) -> subprocess.CompletedProcess[str]:
        uname_mock = self.mock_bin / "uname"
        uname_mock.write_text(
            "#!/usr/bin/env bash\n"
            f'printf "%s\\n" "{machine}"\n',
            encoding="utf-8",
        )
        uname_mock.chmod(0o755)
        env = os.environ.copy()
        env["ESP_BOOT_DIR"] = str(self.esp_dir)
        env["PATH"] = f"{self.mock_bin}:{env.get('PATH', '')}"
        env["SHIM_DIR"] = str(self.shim_dir)
        env["SYSTEMD_BOOT_DIR"] = str(self.sd_dir)
        return subprocess.run(
            [str(SCRIPT_PATH)],
            capture_output=True,
            check=False,
            env=env,
            text=True,
        )

    def test_architecture_dispatch_and_shim_copy(self) -> None:
        arch_cases = [
            ("x86_64", "x64", "X64"),
            ("amd64", "x64", "X64"),
            ("aarch64", "aa64", "AA64"),
            ("arm64", "aa64", "AA64"),
        ]
        for machine, efi_arch, upper_arch in arch_cases:
            with self.subTest(machine=machine):
                shutil.rmtree(self.esp_dir, ignore_errors=True)
                shutil.rmtree(self.sd_dir, ignore_errors=True)
                shutil.rmtree(self.shim_dir, ignore_errors=True)
                self.sd_dir.mkdir()
                self.shim_dir.mkdir()

                (self.shim_dir / f"BOOT{upper_arch}.EFI").write_text(
                    "shim-bin", encoding="utf-8"
                )
                (self.shim_dir / f"mm{efi_arch}.efi").write_text(
                    "mm-bin", encoding="utf-8"
                )
                (self.sd_dir / f"systemd-boot{efi_arch}.efi").write_text(
                    "sd-unsigned", encoding="utf-8"
                )
                (
                    self.sd_dir / f"systemd-boot{efi_arch}.efi.signed"
                ).write_text("sd-signed", encoding="utf-8")

                res = self._run_script(machine)
                self.assertEqual(res.returncode, 0, msg=res.stderr)
                self.assertEqual(
                    (self.esp_dir / f"BOOT{upper_arch}.EFI").read_text(
                        encoding="utf-8"
                    ),
                    "shim-bin",
                )
                self.assertEqual(
                    (self.esp_dir / f"mm{efi_arch}.efi").read_text(
                        encoding="utf-8"
                    ),
                    "mm-bin",
                )
                self.assertEqual(
                    (self.esp_dir / f"grub{efi_arch}.efi").read_text(
                        encoding="utf-8"
                    ),
                    "sd-signed",
                )

    def test_unsupported_architecture_fails(self) -> None:
        res = self._run_script("riscv64")
        self.assertEqual(res.returncode, 1)
        self.assertIn("Unsupported architecture", res.stderr)

    def test_shim_only_without_systemd_boot(self) -> None:
        (self.shim_dir / "BOOTX64.EFI").write_text(
            "shim-only", encoding="utf-8"
        )
        res = self._run_script("x86_64")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(
            (self.esp_dir / "BOOTX64.EFI").read_text(encoding="utf-8"),
            "shim-only",
        )
        self.assertFalse((self.esp_dir / "grubx64.efi").exists())

    def test_systemd_boot_fallback_when_shim_missing(self) -> None:
        (self.sd_dir / "systemd-bootx64.efi").write_text(
            "sd-fallback", encoding="utf-8"
        )
        res = self._run_script("x86_64")
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertEqual(
            (self.esp_dir / "BOOTX64.EFI").read_text(encoding="utf-8"),
            "sd-fallback",
        )
        self.assertEqual(
            (self.esp_dir / "grubx64.efi").read_text(encoding="utf-8"),
            "sd-fallback",
        )

    def test_fails_when_both_shim_and_systemd_boot_missing(self) -> None:
        res = self._run_script("x86_64")
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("No shim or systemd-boot EFI binary found", res.stderr)
        self.assertIn(str(self.shim_dir), res.stderr)
        self.assertIn(str(self.sd_dir), res.stderr)

    def test_help_prints_usage_and_exits_zero(self) -> None:
        res = subprocess.run(
            [str(SCRIPT_PATH), "--help"],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr)
        self.assertIn("Usage: update-bootloader.sh", res.stdout)
        self.assertIn("ESP_BOOT_DIR", res.stdout)

    def test_help_with_trailing_arguments_exits_two(self) -> None:
        for args in (["--help", "--extra"], ["-h", "extra"]):
            with self.subTest(args=args):
                res = subprocess.run(
                    [str(SCRIPT_PATH), *args],
                    capture_output=True,
                    check=False,
                    text=True,
                )
                self.assertEqual(res.returncode, 2)
                self.assertEqual(res.stdout, "")
                self.assertIn("Unexpected argument", res.stderr)
                self.assertIn("Usage: update-bootloader.sh", res.stderr)

    def test_unknown_argument_exits_two(self) -> None:
        res = subprocess.run(
            [str(SCRIPT_PATH), "--bogus"],
            capture_output=True,
            check=False,
            text=True,
        )
        self.assertEqual(res.returncode, 2)
        self.assertIn("Unknown argument", res.stderr)


if __name__ == "__main__":
    unittest.main()
