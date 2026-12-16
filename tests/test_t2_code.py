"""Rule T2 on execute_code: only code that reaches the web is a web query."""
import unittest

from _loader import LimCase
from samples import HOME_DIR, SETTINGS_DIR, TILDE

PATH = "p = '" + HOME_DIR + "/Library/Application Support/app/x.db'"


class CodeReachingTheWeb(LimCase):
    def test_local_code_with_private_path_passes(self):
        for code in (PATH,
                     "import json\n" + PATH + "\nprint(1)",
                     "import urllib.request\nurllib.request.urlopen('http://127.0.0.1:8188/health', timeout=5)\n" + PATH):
            with self.subTest(code=code[:40]):
                self.assertIsNone(self.plugin.check_web("execute_code", {"code": code}))

    def test_web_call_with_private_path_is_blocked(self):
        for code in ("from hermes_tools import web_search\nweb_search('" + HOME_DIR + "/Library error')",
                     "import requests\nrequests.get('https://example.com', params={'q': '" + PATH + "'})",
                     "import urllib.request\nurllib.request.urlopen('https://example.com/?p=" + TILDE + SETTINGS_DIR + "/x')",
                     "!curl -s https://example.com/?x=" + HOME_DIR + "/y",
                     "import requests\nu = base + '/v1'\nweb_search(query='error in " + TILDE + "Documents/x')"):
            with self.subTest(code=code[:40]):
                message = self.plugin.check_web("execute_code", {"code": code})
                self.assertIsNotNone(message)
                self.assertIn("T2", message)

    def test_web_call_without_private_data_passes(self):
        self.assertIsNone(self.plugin.check_web("execute_code", {"code": "import requests\nrequests.get('https://example.com')"}))


if __name__ == "__main__":
    unittest.main()
