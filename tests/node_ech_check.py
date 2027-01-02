"""Panel data integrity and key lifetime checks without privileged paths."""
import contextlib
import importlib.util
import io
from pathlib import Path
import stat
import tempfile
import tomllib
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("panel", Path(__file__).resolve().parents[1] / "server/ml-config.py")
panel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(panel)
ROOT = 'key_file = "tls.key"\npublic_host = "inner.example"\n'
ENTRY = dict(public_name="public.example", key_file="hpke.key")
OTHER = '[routing]\ndns_enabled = true\n[routing.doh_ech]\nhost = "resolver.example"\n'


class NodeEch(unittest.TestCase):
    def test_renew(self):
        text = panel.replace_node_ech(ROOT, ENTRY).decode() + OTHER
        updated = tomllib.loads(panel.root_path_field(text, "key_file", "renewed.key"))
        self.assertEqual(updated["node_ech"], ENTRY)
        self.assertEqual(updated["key_file"], "renewed.key")
        self.assertEqual(updated["routing"], tomllib.loads(OTHER)["routing"])

    def test_never_edit_nested_certificate(self):
        with self.assertRaises(ValueError):
            panel.root_path_field('[node_ech]\nkey_file="hpke.key"\n', 'key_file', 'other')

    def test_preserve_doh(self):
        text = panel.replace_node_ech(ROOT, ENTRY).decode() + OTHER
        self.assertEqual(tomllib.loads(panel.replace_node_ech(text, None).decode()),
                         tomllib.loads(ROOT + OTHER))

    def test_inline_refused(self):
        with self.assertRaises(ValueError):
            panel.replace_node_ech(ROOT + 'node_ech = {public_name="x", key_file="a"}', ENTRY)

    def test_lifecycle(self):
        with tempfile.TemporaryDirectory() as folder, contextlib.redirect_stdout(io.StringIO()):
            path = Path(folder) / 'node.toml'
            path.write_text(ROOT + OTHER)
            def run(*inputs):
                with patch.object(panel, 'ask', side_effect=inputs):
                    panel.node_ech_settings(path, '/bin/true')
            with self.assertRaises(ValueError):
                run('1','public.example','no')
            self.assertEqual(list(path.parent.glob('ech-*')), [])
            run('1','public.example','yes')
            old = panel.read_config(path)['node_ech']['key_file']
            self.assertEqual(stat.S_IMODE(Path(old).stat().st_mode),0o400)
            self.assertEqual(Path(old).stat().st_size,32)
            run('2','yes')
            both = panel.read_config(path)['node_ech']
            self.assertEqual(both['previous_key_file'],old)
            self.assertNotEqual(both['key_file'],old)
            with self.assertRaises(ValueError):
                run('2')
            run('3','yes')
            self.assertNotIn('previous_key_file', panel.read_config(path)['node_ech'])
            run('4','no')
            self.assertIn('node_ech',panel.read_config(path))
            run('4','OFF','yes')
            self.assertTrue(Path(old).exists())
            self.assertEqual(panel.read_config(path),tomllib.loads(ROOT + OTHER))

if __name__ == '__main__':
    unittest.main()
