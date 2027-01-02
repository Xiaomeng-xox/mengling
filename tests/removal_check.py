"""Node removal regression in a temporary tree with a simulated service manager."""
import contextlib
import importlib.util
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('panel', Path(__file__).resolve().parents[1]/'server/ml-config.py')
panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(panel)


class Removal(unittest.TestCase):
    def exercise(self, fail):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root = Path(tmp)
            path = root/'config.toml'
            unit = 'mengling.service'
            path.write_text('devices_file="local.sqlite3"\n')
            live = {unit, 'ml-page-main.socket', 'ml-page-main.service'}
            initial = live.copy()
            calls = []

            def run(cmd, op, *names):
                self.assertEqual(cmd, 'systemctl')
                calls.append((op, *names))
                if op == 'disable':
                    live.clear()
                elif op == 'start':
                    live.add(names[0])

            stack.enter_context(patch.multiple(panel, SITE_ROOT=root/'sites', SYSTEM=root/'units',
                ML_WEB=root/'web', managed=lambda p: True, nodes=lambda r: [(unit,'main',path)],
                configs=lambda r: [path], ask=lambda _: 'main', active=live.__contains__,
                command=lambda *a: 'enabled', run=run, site_object=lambda *a: None))
            folder, _, _ = panel.site_names(path)
            folder.mkdir(parents=True)
            page = panel.ml_index(folder)
            page.parent.mkdir(parents=True)
            files = {folder/'proof': b'proof', page: b'home', panel.enroll_file(path): b'binding'}
            defs = panel.site_units(path, 8111)
            files.update({k: v.encode() for k,v in defs.items()})
            for p, data in files.items():
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(data)
            original = Path.unlink
            target = {'config':path, 'unit': list(defs)[1], 'page':page}.get(fail)

            def remove(p, *a, **kw):
                if p == target:
                    raise OSError('injected')
                original(p, *a, **kw)

            with patch.object(Path, 'unlink', remove), contextlib.redirect_stdout(io.StringIO()):
                if fail:
                    with self.assertRaisesRegex(OSError, 'injected'):
                        panel.remove_node(root, unit)
                    self.assertTrue(path.is_file())
                    self.assertEqual(live, initial)
                    self.assertIn(('enable',unit), calls)
                    self.assertLess(calls.index(('daemon-reload',)), calls.index(('start', unit)))
                    for p, data in files.items():
                        self.assertEqual(p.read_bytes(), data)
                else:
                    panel.remove_node(root, unit)
                    self.assertFalse(path.exists() or live or any(p.exists() for p in files))
                    dest, = root.glob('.removed-*')
                    self.assertEqual((dest/'homepage.html').read_bytes(), b'home')
                    self.assertEqual((dest/'site/proof').read_bytes(), b'proof')

    def test_commit(self): self.exercise(None)
    def test_last_unlink(self): self.exercise('config')
    def test_partial_units(self): self.exercise('unit')
    def test_page(self): self.exercise('page')


if __name__ == '__main__':
    unittest.main()
