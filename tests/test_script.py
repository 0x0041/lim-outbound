"""lim-crosscheck: every command runs against a temporary LIM_HOME."""
import ast
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from _loader import SCRIPT, LimCase
from samples import DUMMY, HOME_DIR, HOME_PREFIX, SETTINGS_DIR, TILDE
from samples import TELEGRAM as TG
GOOD = {"claims_total": 12, "confirmed": 9, "refuted": 2, "unverifiable": 1}


class ScriptCase(LimCase):
    def run_script(self, *args, check=False, session_env=None):
        # a controlled environment: HERMES_SESSION_ID is present only when a test asks for it
        env = {"PATH": os.environ.get("PATH", ""), "HOME": str(self.home.parent), "LIM_HOME": str(self.home)}
        for name in ("LANG", "LC_ALL"):
            if os.environ.get(name):
                env[name] = os.environ[name]
        if session_env:
            env["HERMES_SESSION_ID"] = session_env
        proc = subprocess.run([sys.executable, "-B", str(SCRIPT), *args], capture_output=True, text=True, env=env)
        if check:
            self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc

    def work(self, name, text=None):
        path = self.home.parent / name
        if text is not None:
            path.write_text(text, encoding="utf-8")
        return path

    def verdict(self, name="v.json", **overrides):
        data = dict(GOOD)
        data.update(overrides)
        return self.work(name, json.dumps(data))


class Begin(ScriptCase):
    def test_begin_prints_the_task_and_writes_nothing(self):
        draft = self.work("draft.md", "Report draft. " * 40)
        proc = self.run_script("begin", "--draft", str(draft), "--request", "What was done?", "--target", "report", session_env="sess-1", check=True)
        for needle in ("target: report", str(draft), "What was done?", "claims_total", "confirmed", "refuted", "unverifiable",
                       "lim-crosscheck done --verdict", "failed --reason", "exempt --reason"):
            self.assertIn(needle, proc.stdout)
        self.assertFalse(self.logs.exists())
        self.assertEqual(list(self.home.iterdir()), [])

    def test_begin_reads_the_request_from_a_file(self):
        draft = self.work("draft.md", "x")
        request = self.work("request.txt", "Check the sales report")
        proc = self.run_script("begin", "--draft", str(draft), "--request", str(request), "--session", "sess-9", check=True)
        self.assertIn("Check the sales report", proc.stdout)
        self.assertIn("--session sess-9", proc.stdout)

    def test_begin_with_missing_draft_exits_1(self):
        proc = self.run_script("begin", "--draft", str(self.home / "nope.md"), "--request", "x")
        self.assertEqual(proc.returncode, 1)
        self.assertIn("not found", proc.stderr)


class Done(ScriptCase):
    def test_valid_verdict_is_recorded_as_ok(self):
        v = self.verdict()
        proc = self.run_script("done", "--verdict", str(v), "--no-session", check=True)
        records = self.read_journal()
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual((record["kind"], record["status"], record["session_id"], record["second_pass"], record["id"]),
                         ("crosscheck", "ok", None, False, proc.stdout.strip()))
        self.assertEqual(record["verdict"], GOOD)
        self.assertEqual(os.stat(self.journal).st_mode & 0o777, 0o600)
        # the plugin's K8 lookup accepts what the script wrote
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="any-session"), self.long_text(1600))

    def test_session_and_second_pass_are_stored(self):
        v = self.verdict()
        self.run_script("done", "--verdict", str(v), "--session", "sess-7", "--second-pass", check=True)
        record = self.read_journal()[0]
        self.assertEqual((record["session_id"], record["second_pass"]), ("sess-7", True))

    def test_invalid_verdicts_exit_1_and_write_nothing(self):
        v = self.work("v.json")
        missing = self.home / "missing.json"
        cases = [
            ("missing key", lambda: v.write_text(json.dumps({"claims_total": 3, "confirmed": 3, "refuted": 0})), [str(v)]),
            ("negative", lambda: self.verdict(confirmed=-1), [str(v)]),
            ("float", lambda: self.verdict(confirmed=1.5), [str(v)]),
            ("bool", lambda: self.verdict(confirmed=True), [str(v)]),
            ("string", lambda: self.verdict(confirmed="9"), [str(v)]),
            ("refuted above total", lambda: self.verdict(claims_total=1, refuted=2), [str(v)]),
            ("not an object", lambda: v.write_text("[1, 2]"), [str(v)]),
            ("broken json", lambda: v.write_text("{"), [str(v)]),
            ("no file", lambda: None, [str(missing)]),
        ]
        for label, setup, target in cases:
            with self.subTest(label):
                setup()
                proc = self.run_script("done", "--verdict", *target)
                self.assertEqual(proc.returncode, 1, proc.stdout)
                self.assertTrue(proc.stderr.strip().startswith("lim-crosscheck:"), proc.stderr)
        self.assertFalse(self.journal.exists())

    def test_missing_verdict_argument_is_a_usage_error(self):
        proc = self.run_script("done")
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(self.journal.exists())


class SessionBinding(ScriptCase):
    def test_record_takes_hermes_session_id_from_the_environment(self):
        for args in (("done", "--verdict", str(self.verdict())), ("failed", "--reason", "no access"), ("exempt", "--reason", "one source")):
            with self.subTest(command=args[0]):
                self.run_script(*args, session_env="sess-from-env", check=True)
                self.assertEqual(self.read_journal()[-1]["session_id"], "sess-from-env")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="sess-from-env"), self.long_text(1600))

    def test_explicit_session_wins_over_the_environment(self):
        self.run_script("done", "--verdict", str(self.verdict()), "--session", "sess-flag", session_env="sess-from-env", check=True)
        self.assertEqual(self.read_journal()[0]["session_id"], "sess-flag")

    def test_without_session_or_variable_the_command_refuses_with_code_2(self):
        for args in (("done", "--verdict", str(self.verdict())), ("failed", "--reason", "x"), ("exempt", "--reason", "x")):
            with self.subTest(command=args[0]):
                proc = self.run_script(*args)
                self.assertEqual(proc.returncode, 2, proc.stdout)
                self.assertIn("HERMES_SESSION_ID", proc.stderr)
                self.assertIn("--no-session", proc.stderr)
        self.assertFalse(self.journal.exists())

    def test_no_session_flag_writes_a_null_session(self):
        self.run_script("done", "--verdict", str(self.verdict()), "--no-session", session_env="sess-from-env", check=True)
        self.assertEqual(self.read_journal()[0]["session_id"], None)

    def test_session_and_no_session_together_is_a_usage_error(self):
        proc = self.run_script("done", "--verdict", str(self.verdict()), "--session", "a", "--no-session")
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(self.journal.exists())

    def test_begin_hint_always_carries_the_session_id(self):
        draft = self.work("draft.md", "x")
        out = self.run_script("begin", "--draft", str(draft), "--request", "?", session_env="sess-from-env", check=True).stdout
        self.assertEqual(out.count("--session sess-from-env"), 3)  # done, failed, exempt
        out = self.run_script("begin", "--draft", str(draft), "--request", "?", "--session", "sess-flag", session_env="sess-from-env", check=True).stdout
        self.assertIn("lim-crosscheck done --verdict <file.json> --session sess-flag", out)
        proc = self.run_script("begin", "--draft", str(draft), "--request", "?")
        self.assertEqual(proc.returncode, 2)

    def test_an_invalid_verdict_is_reported_before_the_missing_session(self):
        proc = self.run_script("done", "--verdict", str(self.work("v.json", "[1, 2]")))
        self.assertEqual(proc.returncode, 1)


class StatusRecords(ScriptCase):
    def test_failed_records_the_reason_and_the_plugin_quotes_it(self):
        self.run_script("failed", "--reason", "the checker did not answer", "--session", "s1", check=True)
        record = self.read_journal()[0]
        self.assertEqual((record["kind"], record["status"], record["reason"], record["session_id"]),
                         ("crosscheck", "failed", "the checker did not answer", "s1"))
        marked = self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1")
        self.assertTrue(marked.endswith("> ⚠ Cross-check failed: the checker did not answer"))

    def test_exempt_records_the_reason_and_the_plugin_stays_silent(self):
        self.run_script("exempt", "--reason", "answer from a single source", "--no-session", check=True)
        record = self.read_journal()[0]
        self.assertEqual((record["kind"], record["status"], record["reason"]), ("exempt", "exempt", "answer from a single source"))
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"), self.long_text(1600))
        self.assertEqual(self.read_events()[0]["message"], "long reply sent without a cross-check: answer from a single source")

    def test_empty_reason_exits_1_and_writes_nothing(self):
        proc = self.run_script("exempt", "--reason", "   ")
        self.assertEqual(proc.returncode, 1)
        self.assertFalse(self.journal.exists())


class Stats(ScriptCase):
    def test_stats_counts_checked_exempt_and_claims(self):
        self.run_script("done", "--verdict", str(self.verdict("v1.json")), "--no-session", check=True)
        self.run_script("done", "--verdict", str(self.verdict("v2.json", claims_total=5, confirmed=5, refuted=0, unverifiable=0)),
                        "--second-pass", "--no-session", check=True)
        self.run_script("exempt", "--reason", "answer from a single source", "--no-session", check=True)
        self.run_script("failed", "--reason", "no access", "--no-session", check=True)
        self.add_record(age_minutes=60 * 24 * 40, verdict={"confirmed": 100, "refuted": 100, "unverifiable": 100})  # outside the window
        out = self.run_script("stats", "--days", "30", check=True).stdout
        for needle in ("Replies checked: 2", "second pass: 1", "Exempt from checking: 1", "1 × answer from a single source",
                       "Claims confirmed: 14", "Claims refuted: 2", "Unverifiable: 1"):
            self.assertIn(needle, out)
        self.assertNotIn("100", out)

    def test_stats_on_an_empty_journal(self):
        out = self.run_script("stats", check=True).stdout
        self.assertIn("Replies checked: 0", out)


class Check(ScriptCase):
    def test_clean_file_exits_0(self):
        target = self.work("report.md", "An ordinary report without secrets or private paths.\n")
        proc = self.run_script("check", str(target), check=True)
        self.assertIn("secrets 0, private terms 0", proc.stdout)

    def test_dirty_file_lists_positions_without_values(self):
        target = self.work("report.md", "Line one.\npassword=" + "correct-horse-battery\nSee " + HOME_DIR + "/Library and " + TILDE + SETTINGS_DIR + "/config\n" + TG + "\n")
        proc = self.run_script("check", str(target))
        self.assertEqual(proc.returncode, 1)
        for needle in ("line 2: secret credential (medium confidence)", f'line 3: private term "{HOME_PREFIX}"',
                       f'line 3: private term "{TILDE}"', "line 4: secret telegram-bot-token (high confidence)"):
            self.assertIn(needle, proc.stdout)
        self.assertNotIn("correct-horse-battery", proc.stdout)
        self.assertNotIn(TG[11:], proc.stdout)

    def test_check_honours_allow_txt(self):
        (self.home / "allow.txt").write_text(DUMMY.split("=", 1)[1] + "\n", encoding="utf-8")
        target = self.work("report.md", DUMMY + "\n")
        self.run_script("check", str(target), check=True)

    def test_check_missing_file_exits_1(self):
        proc = self.run_script("check", str(self.home / "nope.md"))
        self.assertEqual(proc.returncode, 1)


class ScriptFile(ScriptCase):
    def test_script_is_executable_with_a_python3_shebang(self):
        self.assertEqual(SCRIPT.read_text(encoding="utf-8").splitlines()[0], "#!/usr/bin/env python3")
        self.assertEqual(os.stat(SCRIPT).st_mode & 0o777, 0o755)

    def test_script_imports_stdlib_and_the_plugin_package_only(self):
        names = set()
        for node in ast.walk(ast.parse(SCRIPT.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                names.add(node.module.split(".")[0])
        names.discard("limoutbound")
        if hasattr(sys, "stdlib_module_names"):
            self.assertTrue(names <= set(sys.stdlib_module_names), names - set(sys.stdlib_module_names))

    def test_help_exits_0(self):
        out = self.run_script("--help", check=True).stdout
        for command in ("begin", "done", "failed", "exempt", "stats", "check"):
            self.assertIn(command, out)


if __name__ == "__main__":
    unittest.main()
