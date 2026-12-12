#!/usr/bin/env python3
"""Focused tests for derive_conf.py's fail-closed Samsung derivations."""

import struct
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import derive_conf as dc


class DefexTests(unittest.TestCase):
    def test_direct_pid_table_is_derived(self):
        page = 0xFFFFFFC00AC53000
        insns = [
            (0x1000, 'cmp', 'w25, #0x8, lsl #12 // =0x8000'),
            (0x1004, 'b.hi', '0x2000'),
            (0x1008, 'adrp', f'x8, 0x{page:x}'),
            (0x100c, 'add', 'x8, x8, #0x740'),
            (0x1010, 'add', 'x8, x8, x25, lsl #3'),
            (0x1014, 'ldr', 'x8, [x8]'),
            (0x1018, 'cmp', 'w23, #0x8, lsl #12 // =0x8000'),
            (0x101c, 'b.hi', '0x3000'),
            (0x1020, 'adrp', f'x9, 0x{page:x}'),
            (0x1024, 'add', 'x9, x9, #0x740'),
            (0x1028, 'add', 'x9, x9, x23, lsl #3'),
            (0x102c, 'ldr', 'x9, [x9]'),
        ]
        self.assertEqual(dc.defex_table_from_insns(insns), page + 0x740)

    def test_ambiguous_tables_fail_closed(self):
        insns = [
            (0x1000, 'cmp', 'w25, #0x8, lsl #12'),
            (0x1004, 'adrp', 'x8, 0xffffffc00ac53000'),
            (0x1008, 'add', 'x8, x8, #0x740'),
            (0x100c, 'add', 'x8, x8, x25, lsl #3'),
            (0x1010, 'ldr', 'x8, [x8]'),
            (0x1014, 'cmp', 'w23, #0x8, lsl #12'),
            (0x1018, 'adrp', 'x9, 0xffffffc00ac53000'),
            (0x101c, 'add', 'x9, x9, #0x748'),
            (0x1020, 'add', 'x9, x9, x23, lsl #3'),
            (0x1024, 'ldr', 'x9, [x9]'),
        ]
        with self.assertRaisesRegex(dc.DeriveError, 'ambiguous'):
            dc.defex_table_from_insns(insns)

    def test_symbol_and_disassembly_must_agree(self):
        table = 0xFFFFFFC00AC53740
        insns = [
            (0x1000, 'cmp', 'w25, #0x8, lsl #12'),
            (0x1004, 'adrp', 'x8, 0xffffffc00ac53000'),
            (0x1008, 'add', 'x8, x8, #0x740'),
            (0x100c, 'add', 'x8, x8, x25, lsl #3'),
            (0x1010, 'ldr', 'x8, [x8]'),
        ]
        symbols = {'creds_fast_hash': table, 'get_task_creds': 0x2000}
        with mock.patch.object(dc, 'disassemble_at', return_value=insns):
            self.assertEqual(dc.find_defex_creds_hash('unused', symbols, {}),
                             table)
            symbols['creds_fast_hash'] = table + 8
            with self.assertRaisesRegex(dc.DeriveError, 'mismatch'):
                dc.find_defex_creds_hash('unused', symbols, {})
            del symbols['creds_fast_hash']
            self.assertEqual(dc.find_defex_creds_hash('unused', symbols, {}),
                             table)


class ArtifactTests(unittest.TestCase):
    def test_btf_carver_ignores_false_magic(self):
        header = b'\x9f\xeb' + struct.pack(
            '<BBIIIII', 1, 0, 24, 0, 4, 4, 4)
        valid = header + b'TYPE' + b'STR!'
        data = b'\x9f\xeb\x01\x00' + b'\x00' * 32 + valid
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / 'Image'
            image.write_bytes(data)
            carved = Path(dc.btf_from_image(image, tmp))
            self.assertEqual(carved.read_bytes(), valid)

    def test_identity_pin_requires_both_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = SimpleNamespace(workdir=tmp, vmlinux='vmlinux', image=None,
                                   boot_img=None, samsung=True,
                                   device_model='SM-S741B',
                                   android_release='')
            with self.assertRaisesRegex(dc.DeriveError, 'supplied together'):
                dc.prepare_inputs(args)

    def test_default_samsung_output_uses_identity(self):
        args = SimpleNamespace(device_model='SM-S741B', device='Galaxy S26 FE')
        conf = {'samsung_mode': 1, 'release':
                '6.6.127-android15-8-abogkiS741BXXS3AZK1-4k',
                'page_size': 4096}
        self.assertEqual(
            dc.default_output(args, conf),
            'conf/samsung/samsung-sm-s741b-'
            '6.6.127-android15-8-abogkiS741BXXS3AZK1-4k.conf')


class OutputTests(unittest.TestCase):
    def test_samsung_conf_uses_prefix_and_endgame_fields(self):
        root = Path(__file__).resolve().parents[1]
        profile = root / 'conf/unsupported/samsung-a15xzh-5.15.189.conf'
        conf = {}
        for line in profile.read_text().splitlines():
            line = line.split('#', 1)[0].strip()
            if '=' not in line:
                continue
            key, value = (part.strip() for part in line.split('=', 1))
            conf[key] = value.strip('"') if value.startswith('"') else int(value, 0)
        conf['release'] = conf['release_prefix']
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp) / 'samsung.conf'
            dc.write_conf(conf, output, 'Galaxy A15 5G')
            text = output.read_text()
            self.assertIn(f'release_prefix = "{conf["release"]}"', text)
            self.assertNotIn('\nrelease = ', text)
            self.assertIn('samsung_mode = 1', text)
            self.assertIn(f'defex_creds_hash = 0x{conf["defex_creds_hash"]:016x}',
                          text)
            self.assertIn('samsung_package = "me.weishu.kernelsu"', text)


class SiteTests(unittest.TestCase):
    def test_cache_pointer_copy_is_followed(self):
        cachep = 0xFFFFFFC00A16E188
        page = cachep & ~0xFFF
        insns = [
            (0x1000, 'adrp', f'x23, 0x{page:x}'),
            (0x1004, 'ldr', 'x8, [x23, #0x188]'),
            (0x1008, 'mov', 'x0, x8'),
            (0x100c, 'bl', 'kmem_cache_alloc'),
        ]
        self.assertTrue(dc.resolve_cachep_before(insns, 3, cachep))

    def test_cachep_is_recovered_from_the_init_store(self):
        """An LTO build can drop posix_timers_cache from kallsyms.

        OPPO 6.18.21 (ga78682d7ab51) keeps the variable `__ro_after_init` and
        names it `__timer_data.2`, so only the store in posixtimer_init
        identifies it.  Refusing the profile there would be wrong.
        """
        slot = 0xFFFFFFC081A6B230
        page = slot & ~0xFFF
        insns = [
            (0x2000, 'adrp', f'x0, 0x{page >> 12 << 12:x}'),
            (0x2004, 'add', 'x0, x0, #0x9d9'),
            (0x2008, 'bl', 'kmem_cache_create_args'),
            (0x200c, 'adrp', f'x9, 0x{page:x}'),
            (0x2010, 'str', 'x0, [x9, #0x230]'),
        ]
        with mock.patch.object(dc, 'disassemble_at', return_value=insns):
            got = dc.find_posix_timers_cache(
                'vmlinux', {'posixtimer_init': 0x2000,
                            'init_posix_timers': 0x2000}, {})
        self.assertEqual(got, slot)

    def test_no_init_store_leaves_the_cachep_unknown(self):
        insns = [
            (0x2000, 'nop', ''),
            (0x2004, 'bl', 'kmem_cache_create_args'),
            (0x2008, 'mov', 'x0, xzr'),
        ]
        with mock.patch.object(dc, 'disassemble_at', return_value=insns):
            self.assertIsNone(dc.find_posix_timers_cache(
                'vmlinux', {'posixtimer_init': 0x2000}, {}))



class VendorExtTests(unittest.TestCase):
    """android_arch_task_struct_size decides task_alloc_bytes (F4)."""

    def test_missing_vendor_boot_fails_when_kernel_can_honour_it(self):
        # 6.12: task_struct_vendor_size_setup exists, so 0 is unknown, not none.
        args = SimpleNamespace(vendor_boot=None, no_vendor_ext=False)
        with self.assertRaisesRegex(dc.DeriveError, 'unknown'):
            dc.resolve_vendor_ext(args, {'task_struct_vendor_size_setup': 1}, 0)

    def test_missing_vendor_boot_is_fine_when_kernel_cannot_honour_it(self):
        # 6.1/6.6: no setup function, so the extension cannot apply.
        args = SimpleNamespace(vendor_boot=None, no_vendor_ext=False)
        self.assertEqual(dc.resolve_vendor_ext(args, {}, 0), 0)

    def test_explicit_no_vendor_ext_recorded(self):
        args = SimpleNamespace(vendor_boot=None, no_vendor_ext=True)
        self.assertEqual(
            dc.resolve_vendor_ext(args, {'task_struct_vendor_size_setup': 1}, 0),
            0)

    def test_supplied_value_is_used(self):
        args = SimpleNamespace(vendor_boot='vendor_boot.img', no_vendor_ext=False)
        self.assertEqual(
            dc.resolve_vendor_ext(args, {'task_struct_vendor_size_setup': 1},
                                  512), 512)


class CredReqTests(unittest.TestCase):
    """cred_req comes from cred_init, and BTF's sizeof(cred) is only a hint."""

    @staticmethod
    def _cred_init(imm, libc=False):
        insns = [
            (0x1000, 'mov', 'w3, #0x2000     // =8192'),
            (0x1004, 'adrp', 'x0, 0xffffffc0096ec000'),
            (0x1008, 'add', 'x0, x0, #0x599'),
            (0x100c, 'mov', f'w1, #{imm}'),
            (0x1010, 'mov', 'w2, wzr'),
        ]
        if libc:
            insns.append((0x1014, 'bl', '0x2000 <kmem_cache_alloc>'))
            insns.append((0x1018, 'bl', '0x3000 <kmem_cache_create>'))
        else:
            insns.append((0x1014, 'bl', '0x3000 <kmem_cache_create>'))
        return insns

    def test_cred_init_immediate_wins_over_stale_btf(self):
        # vivo X Fold5: BTF says 0xb0, cred_init passes 0xb8.
        with mock.patch.object(dc, 'disassemble_at',
                               return_value=self._cred_init('0xb8')):
            self.assertEqual(
                dc.find_cred_req('vmlinux', {'cred_init': 0x1000}, {}, 0xb0),
                0xb8)

    def test_agrees_with_btf(self):
        with mock.patch.object(dc, 'disassemble_at',
                               return_value=self._cred_init('0xb0')):
            self.assertEqual(
                dc.find_cred_req('vmlinux', {'cred_init': 0x1000}, {}, 0xb0),
                0xb0)

    def test_ignores_a_prior_kmem_cache_alloc_call(self):
        # An inlined helper before the bl must not supply the immediate.
        with mock.patch.object(dc, 'disassemble_at',
                               return_value=self._cred_init('0xb8', True)):
            self.assertEqual(
                dc.find_cred_req('vmlinux', {'cred_init': 0x1000}, {}, 0xb0),
                0xb8)

    def test_missing_cred_init_falls_back_to_btf(self):
        self.assertEqual(dc.find_cred_req('vmlinux', {}, {}, 0xb0), 0xb0)


class ExecOrderTests(unittest.TestCase):
    """F1: the timer dequeue must follow the new-mm install."""

    FUNC = 0x1000

    def _run(self, insns, symbols=None):
        symbols = symbols if symbols is not None else {'begin_new_exec': self.FUNC}
        with mock.patch.object(dc, 'disassemble_at', return_value=insns):
            return dc.check_exec_order('vmlinux', symbols, {})

    def _bl(self, offset, name):
        return (self.FUNC + offset, 'bl', f'0x{self.FUNC + offset + 4:x} <{name}>')

    def test_dequeue_after_mm_install_passes(self):
        ok, detail = self._run([
            self._bl(0x400, 'exec_mmap'),
            self._bl(0x42c, 'exec_task_namespaces'),
            self._bl(0x440, 'posix_cpu_timers_exit'),
            self._bl(0x44c, 'exit_itimers'),
        ])
        self.assertTrue(ok, detail)

    def test_dequeue_before_mm_install_fails(self):
        # mars (OPPO PMX110, 6.18.21-ab16881216): inlined dup_task_struct and
        # an exec path that drops the timers before the mm is replaced.
        ok, detail = self._run([
            self._bl(0x0b0, 'posix_cpu_timers_exit'),
            self._bl(0x0c0, 'exit_itimers'),
            self._bl(0x1cc, 'membarrier_exec_mmap'),
            self._bl(0x3d0, 'exec_task_namespaces'),
        ])
        self.assertFalse(ok)
        self.assertIn('before the new mm', detail)

    def test_inlined_exec_mmap_uses_membarrier_marker(self):
        ok, detail = self._run([
            self._bl(0x100, 'membarrier_exec_mmap'),
            self._bl(0x140, 'posix_cpu_timers_exit'),
        ])
        self.assertTrue(ok, detail)

    def test_missing_new_mm_marker_fails_closed(self):
        ok, detail = self._run([self._bl(0x100, 'posix_cpu_timers_exit')])
        self.assertFalse(ok)
        self.assertIn('cannot tell', detail)

    def test_missing_dequeue_fails_closed(self):
        ok, detail = self._run([self._bl(0x100, 'exec_mmap')])
        self.assertFalse(ok)
        self.assertIn('not called', detail)

    def test_missing_begin_new_exec_raises(self):
        with self.assertRaises(dc.DeriveError):
            self._run([], symbols={})


if __name__ == '__main__':
    unittest.main()
