"""Rule T2: private paths and terms in outbound web queries."""
import unittest

from _loader import LimCase
from samples import HOME_DIR, HOME_PREFIX, SETTINGS_DIR, TILDE, VAULT


class PrivatePaths(LimCase):
    def test_home_path_is_caught(self):
        hits = self.paths.find_private_terms("how to fix " + HOME_DIR + "/Library/Application Support/app")
        self.assertEqual([(h.term, h.source) for h in hits], [(HOME_PREFIX, "builtin")])
        self.assertEqual(hits[0].describe(), f'"{HOME_PREFIX}" (line 1)')

    def test_every_builtin_marker_is_caught(self):
        for text, terms in (("open " + TILDE + "Documents/x.md", [TILDE]),
                            ("my " + VAULT + "/notes folder", [VAULT]),
                            ("cat " + TILDE + SETTINGS_DIR + "/config.yaml", [TILDE, SETTINGS_DIR]),
                            ("state in .li" + "m/state.db", [".li" + "m/"])):
            with self.subTest(text=text):
                self.assertEqual([h.term for h in self.paths.find_private_terms(text)], terms)

    def test_line_numbers(self):
        hits = self.paths.find_private_terms("first line\nsee " + HOME_DIR + " here\nand " + TILDE + SETTINGS_DIR + " too")
        self.assertEqual([(h.term, h.line) for h in hits], [(HOME_PREFIX, 2), (TILDE, 3), (SETTINGS_DIR, 3)])

    def test_plain_query_passes(self):
        for text in ("python asyncio tutorial site:docs.python.org", "hermes agent plugins validate",
                     "https://example.com/users/john", "what is a .lim file extension in music"):
            with self.subTest(text=text):
                self.assertEqual(self.paths.find_private_terms(text), [])

    def test_private_terms_file_entries_are_case_insensitive(self):
        hits = self.paths.find_private_terms("Project Nightfall notes today", ["Nightfall Notes", "Project Aurora"])
        self.assertEqual([(h.term, h.source) for h in hits], [("Nightfall Notes", "private-terms.txt")])

    def test_private_terms_are_read_from_the_file(self):
        (self.home / "private-terms.txt").write_text("# comment\nProject Aurora\n", encoding="utf-8")
        hits = self.paths.find_private_terms("project aurora release notes", self.core.read_lines(self.core.private_terms_path()))
        self.assertEqual([h.term for h in hits], ["Project Aurora"])


if __name__ == "__main__":
    unittest.main()
