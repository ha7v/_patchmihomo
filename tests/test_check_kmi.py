# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the KMI audit on real ELF references without a prepared kernel."""

from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


CHECK = Path(__file__).resolve().parents[1] / "scripts/check_kmi.py"


class CheckKmiTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def obj(self, name, asm):
        path = self.root / name
        subprocess.run(
            [shutil.which("cc") or "clang", "-x", "assembler", "-c", "-o", path, "-"],
            input=".data\n" + asm + "\n", text=True, check=True,
        )
        return path

    def audit(self, expected, *args):
        result = subprocess.run(
            [sys.executable, CHECK, *args], text=True, capture_output=True,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def test_vdrm_exports(self):
        obj = self.obj("vdrm.o", ".quad drm_crtc_handle_vblank, dma_heap_find, dma_heap_put")
        self.assertIn("3 unique UND symbols", self.audit(0, obj).stdout)

    def test_weak_import_in_fourth_module_is_checked(self):
        first = [self.obj(f"m{i}.o", ".quad dma_buf_put") for i in range(3)]
        last = self.obj("vdrm.o", ".weak missing_kmi_symbol\n.quad dma_heap_put, missing_kmi_symbol")
        result = self.audit(1, *first, last)
        self.assertIn("missing_kmi_symbol", result.stderr)
        self.assertIn("vdrm.o", result.stderr)

    def test_module_only_export_does_not_count_as_builtin(self):
        obj = self.obj("heap.o", ".quad dma_heap_find, dma_heap_put")
        symvers = self.root / "Module.symvers"
        symvers.write_text("0x1 dma_heap_find vmlinux EXPORT_SYMBOL_GPL\n"
                           "0x2 dma_heap_put other_module EXPORT_SYMBOL_GPL\n")
        self.assertIn("dma_heap_put", self.audit(1, "--symvers", symvers, obj).stderr)

    def test_no_imports_is_not_a_successful_audit(self):
        obj = self.obj("empty.o", ".globl local_data\nlocal_data: .quad 0")
        self.assertIn("no named UND", self.audit(2, obj).stderr)
