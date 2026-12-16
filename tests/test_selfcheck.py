"""The plugin's own sources must stay editable after the plugin is enabled: write_file and patch go
through rule T1, so no file under the plugin may contain a literal the secret detector recognises.
The built-in markers of rule T2 are checked the same way: the release gate runs that detector over
every file of the tree, so the markers are assembled from pieces (limoutbound/paths.py)."""
from _loader import PLUGIN_DIR, LimCase
from samples import HIGH_SAMPLES

SUFFIXES = {".py", ".md", ".yaml", ".yml", ".txt", ".json"}


class SourcesStayEditable(LimCase):
    def _text_files(self):
        for path in sorted(PLUGIN_DIR.rglob("*")):
            if path.is_file() and path.suffix in SUFFIXES:
                yield path

    def test_no_plugin_file_contains_a_detectable_secret(self):
        offenders = []
        for path in self._text_files():
            for finding in self.secrets.find_secrets(path.read_text(encoding="utf-8")):
                offenders.append(f"{path.relative_to(PLUGIN_DIR)}:{finding.line} {finding.type} ({finding.confidence})")
        self.assertEqual(offenders, [])

    def test_no_plugin_file_contains_a_builtin_private_marker(self):
        offenders = []
        for path in self._text_files():
            for hit in self.paths.find_private_terms(path.read_text(encoding="utf-8")):
                offenders.append(f"{path.relative_to(PLUGIN_DIR)}:{hit.line} {hit.source}")
        self.assertEqual(offenders, [])

    def test_every_high_pattern_has_a_sample(self):
        self.assertEqual({name for name, _ in self.secrets.HIGH_PATTERNS}, set(HIGH_SAMPLES))


if __name__ == "__main__":
    import unittest
    unittest.main()
