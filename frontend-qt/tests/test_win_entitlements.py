"""Unit tests for Windows iOS main-executable entitlements (NSPB_EXTENDED_VA)."""
from __future__ import annotations

import io
import os
import plistlib
import subprocess
import sys
import tempfile
import unittest
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
QT = HERE.parent
if str(QT) not in sys.path:
    sys.path.insert(0, str(QT))

from nspb_qt.win import build_app, macho_sign, shell_export  # noqa: E402


class AppEntitlementsTest(unittest.TestCase):
    """Tests for macho_sign.app_entitlements() and the entitlement key constants."""

    def test_entitlement_key_constants(self) -> None:
        self.assertEqual(
            macho_sign.ENT_INCREASED_MEMORY_LIMIT,
            'com.apple.developer.kernel.increased-memory-limit',
        )
        self.assertEqual(
            macho_sign.ENT_EXTENDED_VIRTUAL_ADDRESSING,
            'com.apple.developer.kernel.extended-virtual-addressing',
        )

    def test_default_includes_only_increased_memory_limit(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('NSPB_EXTENDED_VA', None)
            ents = macho_sign.app_entitlements()
        self.assertEqual(ents, {macho_sign.ENT_INCREASED_MEMORY_LIMIT: True})
        self.assertNotIn(macho_sign.ENT_EXTENDED_VIRTUAL_ADDRESSING, ents)

    def test_exact_one_enables_extended_virtual_addressing(self) -> None:
        with mock.patch.dict(os.environ, {'NSPB_EXTENDED_VA': '1'}, clear=False):
            ents = macho_sign.app_entitlements()
        self.assertEqual(
            ents,
            {
                macho_sign.ENT_INCREASED_MEMORY_LIMIT: True,
                macho_sign.ENT_EXTENDED_VIRTUAL_ADDRESSING: True,
            },
        )

    def test_other_values_leave_extended_virtual_addressing_off(self) -> None:
        for raw in ('0', 'true', '', 'yes', 'TRUE', ' 1', '1 ', '2'):
            with self.subTest(value=raw), mock.patch.dict(
                os.environ, {'NSPB_EXTENDED_VA': raw}, clear=False
            ):
                ents = macho_sign.app_entitlements()
                self.assertEqual(ents, {macho_sign.ENT_INCREASED_MEMORY_LIMIT: True})
                self.assertNotIn(macho_sign.ENT_EXTENDED_VIRTUAL_ADDRESSING, ents)

    def test_returns_fresh_dict_each_call(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop('NSPB_EXTENDED_VA', None)
            first = macho_sign.app_entitlements()
            first['extra'] = True
            second = macho_sign.app_entitlements()
        self.assertEqual(second, {macho_sign.ENT_INCREASED_MEMORY_LIMIT: True})


class LinkEntitlementsTest(unittest.TestCase):
    """Tests that build_app.link() forwards app_entitlements() to macho_sign.sign()."""

    def _run_link(self, env_updates: dict[str, str | None]) -> tuple[mock.MagicMock, list[list[str]], str]:
        clang_cmds: list[list[str]] = []

        def fake_run(cmd, *_a, **_kw):
            clang_cmds.append([str(c) for c in cmd])
            return subprocess.CompletedProcess(cmd, 0, '', '')

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / 'DmIOS'
            obj = root / 'main.o'
            obj.write_bytes(b'')
            buf = io.StringIO()
            with mock.patch.dict(os.environ, {}, clear=False):
                os.environ.pop('NSPB_ENTITLEMENTS', None)
                os.environ.pop('NSPB_EXTENDED_VA', None)
                for k, v in env_updates.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
                with (
                    mock.patch.object(build_app.subprocess, 'run', side_effect=fake_run),
                    mock.patch.object(build_app, 'check_executable', return_value=None),
                    mock.patch.object(build_app.macho_sign, 'sign', return_value=512) as sign_mock,
                    redirect_stdout(buf),
                ):
                    build_app.link(
                        root / 'clang',
                        root / 'iPhoneOS26.0.sdk',
                        [obj],
                        ['UIKit'],
                        out,
                        '26.0',
                        [],
                        None,
                        root / 'lld',
                        bundle_id='org.nxnative.test',
                    )
            return sign_mock, clang_cmds, buf.getvalue()

    def test_link_passes_only_increased_memory_limit_by_default(self) -> None:
        sign_mock, clang_cmds, log_out = self._run_link({'NSPB_EXTENDED_VA': None})
        self.assertEqual(len(clang_cmds), 1)
        self.assertIn('-Wl,-adhoc_codesign', clang_cmds[0])
        sign_mock.assert_called_once()
        _out, bundle_id, ents = sign_mock.call_args[0]
        self.assertEqual(bundle_id, 'org.nxnative.test')
        self.assertEqual(ents, {macho_sign.ENT_INCREASED_MEMORY_LIMIT: True})
        self.assertIn('Increased Memory Limit entitlement (512 B)', log_out)
        self.assertNotIn('Extended Virtual Addressing', log_out)

    def test_link_passes_both_entitlements_when_extended_va_is_one(self) -> None:
        sign_mock, clang_cmds, log_out = self._run_link({'NSPB_EXTENDED_VA': '1'})
        self.assertEqual(len(clang_cmds), 1)
        self.assertIn('-Wl,-adhoc_codesign', clang_cmds[0])
        sign_mock.assert_called_once()
        _out, bundle_id, ents = sign_mock.call_args[0]
        self.assertEqual(bundle_id, 'org.nxnative.test')
        self.assertEqual(
            ents,
            {
                macho_sign.ENT_INCREASED_MEMORY_LIMIT: True,
                macho_sign.ENT_EXTENDED_VIRTUAL_ADDRESSING: True,
            },
        )
        self.assertIn(
            'Increased Memory Limit and Extended Virtual Addressing entitlements (512 B)',
            log_out,
        )

    def test_link_respects_nspb_entitlements_zero_gate(self) -> None:
        sign_mock, clang_cmds, _log_out = self._run_link(
            {'NSPB_ENTITLEMENTS': '0', 'NSPB_EXTENDED_VA': '1'}
        )
        self.assertEqual(len(clang_cmds), 1)
        self.assertNotIn('-Wl,-adhoc_codesign', clang_cmds[0])
        sign_mock.assert_not_called()

    def test_link_framework_signs_without_entitlements_even_with_extended_va(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            out = root / 'DmGame0100A0800E9C4000'
            obj = root / 'main.o'
            obj.write_bytes(b'')
            with (
                mock.patch.dict(os.environ, {'NSPB_EXTENDED_VA': '1'}, clear=False),
                mock.patch.object(
                    build_app.subprocess,
                    'run',
                    return_value=subprocess.CompletedProcess(['clang'], 0, '', ''),
                ),
                mock.patch.object(build_app, 'check_dylib', return_value=None),
                mock.patch.object(build_app.macho_sign, 'sign', return_value=256) as sign_mock,
                redirect_stdout(io.StringIO()),
            ):
                build_app.link_framework(
                    root / 'clang',
                    root / 'iPhoneOS26.0.sdk',
                    [obj],
                    ['UIKit'],
                    out,
                    'DmGame0100A0800E9C4000',
                    '26.0',
                    [],
                    None,
                    root / 'lld',
                    bundle_id='org.nxnative.test.DmGame',
                )
        sign_mock.assert_called_once_with(out, 'org.nxnative.test.DmGame', None)


class ShellSigningEntitlementsTest(unittest.TestCase):
    """Tests that shared-shell export signs DmShell using macho_sign.app_entitlements()."""

    def test_shell_entitlements_constant_remains_available(self) -> None:
        self.assertIsInstance(shell_export.SHELL_ENTITLEMENTS, dict)
        self.assertTrue(shell_export.SHELL_ENTITLEMENTS.get(macho_sign.ENT_INCREASED_MEMORY_LIMIT))

    def test_shell_signing_uses_app_entitlements(self) -> None:
        cases = [
            (None, {macho_sign.ENT_INCREASED_MEMORY_LIMIT: True}),
            (
                '1',
                {
                    macho_sign.ENT_INCREASED_MEMORY_LIMIT: True,
                    macho_sign.ENT_EXTENDED_VIRTUAL_ADDRESSING: True,
                },
            ),
        ]
        for va_value, expected_ents in cases:
            with self.subTest(NSPB_EXTENDED_VA=va_value), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                shell_root = root / 'shell_root'
                repo_root = root / 'repo'
                repo_root.mkdir()
                tpl = root / 'template' / shell_export.APP_NAME
                tpl.mkdir(parents=True)
                (tpl / shell_export.SCHEME).write_bytes(b'fake-dmshell-macho')
                with open(tpl / 'Info.plist', 'wb') as pf:
                    plistlib.dump(
                        {
                            'CFBundleExecutable': shell_export.SCHEME,
                            'CFBundleIdentifier': shell_export.DEFAULT_BUNDLE_ID,
                        },
                        pf,
                    )

                def fake_run(cmd, *_a, **_kw):
                    cmd_list = [str(c) for c in cmd]
                    if len(cmd_list) >= 3 and cmd_list[1].endswith('pack_ipa.py'):
                        tmp_ipa = Path(cmd_list[2])
                        with zipfile.ZipFile(tmp_ipa, 'w') as zf:
                            zf.writestr(f'Payload/{shell_export.APP_NAME}/{shell_export.SCHEME}', b'bin')
                        return subprocess.CompletedProcess(cmd_list, 0, '', '')
                    return subprocess.CompletedProcess(cmd_list, 1, '', '')

                library = shell_export.ShellLibrary(bundle_id='org.nxnative.shell', games=[])
                with mock.patch.dict(os.environ, {}, clear=False):
                    if va_value is None:
                        os.environ.pop('NSPB_EXTENDED_VA', None)
                    else:
                        os.environ['NSPB_EXTENDED_VA'] = va_value
                    with (
                        mock.patch.object(shell_export, 'find_shell_template', return_value=tpl),
                        mock.patch.object(shell_export, '_prepare_fonts', return_value=None),
                        mock.patch.object(shell_export.subprocess, 'run', side_effect=fake_run),
                        mock.patch.object(shell_export.fix_ipa_modes, 'fix', return_value='ok'),
                        mock.patch.object(
                            shell_export.macho_sign,
                            'app_entitlements',
                            wraps=macho_sign.app_entitlements,
                        ) as ents_spy,
                        mock.patch.object(shell_export.macho_sign, 'sign', return_value=512) as sign_mock,
                    ):
                        ok, _ipa, msg, _notes = shell_export._stage_and_pack_shell_ipa(
                            library=library,
                            root_p=shell_root,
                            repo_p=repo_root,
                            py_exe=sys.executable,
                            notes=[],
                            _t=lambda key, *a: key,
                            log=lambda _s: None,
                            stage_cb=None,
                            entry_limit=shell_export.ZIP32_ENTRY_LIMIT,
                        )

                self.assertTrue(ok, msg)
                ents_spy.assert_called_once_with()
                sign_mock.assert_called_once()
                exe_path, bundle_id, passed_ents = sign_mock.call_args[0]
                self.assertEqual(Path(exe_path).name, shell_export.SCHEME)
                self.assertEqual(bundle_id, 'org.nxnative.shell')
                self.assertEqual(passed_ents, expected_ents)


if __name__ == '__main__':
    unittest.main(verbosity=2)
