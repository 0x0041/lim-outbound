"""The plugin's hook callbacks, called with the exact keyword sets the Hermes sources send:
pre_tool_call — hermes_cli/plugins.py:1320-1324 (+ telemetry_schema_version, plugins_dispatch.py:322);
transform_llm_output — agent/turn_finalizer.py:549-550."""
import json
import os
import re
import unittest
from unittest import mock

from _loader import PLUGIN_DIR, LimCase
from samples import DUMMY, DUMMY_VALUE, EXTRA_SAMPLES, HIGH_SAMPLES, HOME_DIR, HOME_PREFIX, MEDIUM_SAMPLES, PGP_PRIVATE_KEY, SETTINGS_DIR, TILDE, VAULT, medium

PRE_TOOL_CALL_KWARGS = dict(
    task_id="task-1", session_id="sess-1", tool_call_id="call-1", turn_id="turn-1", api_request_id="req-1",
    middleware_trace=[], conversation_id="conv-1", telemetry_schema_version=1,
)
TRANSFORM_KWARGS = dict(session_id="sess-1", model="test-model", platform="cli", turn_id="turn-1")
TG = HIGH_SAMPLES["telegram-bot-token"]
SK = HIGH_SAMPLES["api-key"]
MED = medium(MEDIUM_SAMPLES[0])
SHA256 = "5994471abb01112afcc18159f6cc74b4f511b99806da59b3caf5a9c173cacfc5"


class FakeCtx:
    def __init__(self):
        self.hooks = {}

    def register_hook(self, name, callback, **kwargs):
        self.hooks.setdefault(name, []).append(callback)


class Hooks(LimCase):
    def call_pre(self, tool_name, args):
        return self.plugin._pre_tool_call(tool_name=tool_name, args=args, **PRE_TOOL_CALL_KWARGS)

    def call_transform(self, text, **overrides):
        kwargs = dict(TRANSFORM_KWARGS)
        kwargs.update(overrides)
        return self.plugin._transform_llm_output(response_text=text, **kwargs)


class Registration(Hooks):
    def test_register_wires_exactly_the_declared_hooks(self):
        ctx = FakeCtx()
        self.plugin.register(ctx)
        self.assertEqual(sorted(ctx.hooks), ["pre_tool_call", "transform_llm_output"])
        self.assertEqual(ctx.hooks["pre_tool_call"], [self.plugin._pre_tool_call])
        self.assertEqual(ctx.hooks["transform_llm_output"], [self.plugin._transform_llm_output])

    def test_manifest_declares_the_registered_hooks(self):
        declared = re.findall(r"^\s*-\s*(\w+)\s*$", (PLUGIN_DIR / "plugin.yaml").read_text(encoding="utf-8"), re.M)
        self.assertEqual(sorted(declared), ["pre_tool_call", "transform_llm_output"])

    def test_scanned_fields(self):
        self.assertEqual(self.plugin.WRITE_FIELDS, {"write_file": ("content",), "patch": ("new_string",), "terminal": ("command",),
                                                    "execute_code": ("code",), "browser_exec": ("code",), "fact_store": ("content",)})
        self.assertEqual(self.plugin.NESTED_WRITE_FIELDS, {"memory": ("operations", ("content",)),
                                                            "skill_manage": ("operations", ("content", "new_string", "file_content")),
                                                            "delegate_task": ("tasks", ("context", "goal"))})
        self.assertEqual(self.plugin.WEB_FIELDS, {"web_search": ("query",), "web_extract": ("urls",), "browser_exec": ("code",), "execute_code": ("code",)})
        self.assertEqual(self.plugin.MEDIUM_PASSES, {"terminal", "execute_code", "browser_exec", "delegate_task"})


class PreToolCallSecrets(Hooks):
    def test_high_confidence_secret_in_terminal_is_blocked_without_the_value(self):
        result = self.call_pre("terminal", {"command": f"export TG={TG} && echo ok"})
        self.assertEqual(result["action"], "block")
        self.assertIn("terminal", result["message"])
        self.assertIn("telegram-bot-token", result["message"])
        self.assertIn("line 1", result["message"])
        self.assertNotIn(TG, result["message"])
        self.assertNotIn(TG[11:], result["message"])
        event = self.read_events()[-1]
        self.assertEqual((event["event"], event["tool"], event["rule"], event["session_id"]), ("block", "terminal", "T1", "sess-1"))
        self.assertNotIn(TG[11:], json.dumps(self.read_events(), ensure_ascii=False))

    def test_medium_confidence_in_terminal_is_not_blocked(self):
        self.assertIsNone(self.call_pre("terminal", {"command": "export " + MED}))
        self.assertEqual(self.read_events(), [])

    def test_medium_confidence_in_write_file_is_blocked_with_allow_hint(self):
        result = self.call_pre("write_file", {"path": "/tmp/notes.md", "content": "# notes\napi_key = " + "abcdefgh12345678\n"})
        self.assertEqual(result["action"], "block")
        self.assertIn("credential (line 2)", result["message"])
        self.assertIn("allow.txt", result["message"])
        self.assertNotIn("abcdefgh12345678", result["message"])

    def test_high_confidence_in_patch_is_blocked(self):
        result = self.call_pre("patch", {"path": "/tmp/x.py", "old_string": "a", "new_string": f'KEY = "{SK}"'})
        self.assertEqual(result["action"], "block")
        self.assertIn("api-key (line 1)", result["message"])
        self.assertNotIn(SK, result["message"])

    def test_secret_in_patch_old_string_is_not_scanned(self):
        self.assertIsNone(self.call_pre("patch", {"path": "/tmp/x.py", "old_string": f'KEY = "{SK}"', "new_string": "KEY = os.environ['K']"}))
        self.assertEqual(self.read_events(), [])

    def test_execute_code_is_checked_like_terminal(self):
        result = self.call_pre("execute_code", {"code": "open('/tmp/k', 'w').write('" + SK + "')", "reset": False})
        self.assertEqual(result["action"], "block")
        self.assertIn("execute_code", result["message"])
        self.assertIn("api-key (line 1)", result["message"])
        self.assertNotIn(SK, result["message"])
        self.assertEqual(self.read_events()[-1]["rule"], "T1")
        self.assertIsNone(self.call_pre("execute_code", {"code": "print('" + MED + "')"}))

    def test_browser_exec_code_with_a_secret_is_blocked_as_t1(self):
        result = self.call_pre("browser_exec", {"code": "fill_input('#pw', '" + SK + "')"})
        self.assertEqual(result["action"], "block")
        self.assertIn("T1", result["message"])
        self.assertIn("browser_exec", result["message"])
        self.assertIsNone(self.call_pre("browser_exec", {"code": "fill_input('#pw', '" + MED + "')"}))

    def test_clean_writes_and_other_tools_pass(self):
        self.assertIsNone(self.call_pre("write_file", {"path": "/tmp/a.md", "content": "secret" + ": " + SHA256 + "\n"}))
        self.assertIsNone(self.call_pre("terminal", {"command": "ls -la"}))
        self.assertIsNone(self.call_pre("execute_code", {"code": "print(1 + 1)"}))
        self.assertIsNone(self.call_pre("read_file", {"path": "/tmp/a.md"}))
        self.assertIsNone(self.call_pre("terminal", None))
        self.assertIsNone(self.call_pre("some_other_tool", {"content": "key " + SK}))
        self.assertEqual(self.read_events(), [])

    def test_allow_txt_entry_lets_the_write_through(self):
        (self.home / "allow.txt").write_text("# comment\n\n" + DUMMY_VALUE + "\n", encoding="utf-8")
        self.assertIsNone(self.call_pre("write_file", {"path": "/tmp/a.md", "content": DUMMY + "\n"}))

    def test_rule_switched_off_in_config_leaves_others_on(self):
        self.write_config(block_secret_writes=False)
        self.assertIsNone(self.call_pre("write_file", {"path": "/tmp/a.md", "content": "key " + TG}))
        self.assertIsNone(self.call_pre("execute_code", {"code": "x = '" + TG + "'"}))
        self.assertEqual(self.call_pre("web_search", {"query": "see " + HOME_DIR})["action"], "block")


class NestedWriteTools(Hooks):
    """memory / fact_store / skill_manage: medium blocks like in file edits; delegate_task: high only."""

    def test_memory_operation_with_a_secret_is_blocked_naming_the_field(self):
        result = self.call_pre("memory", {"operations": [{"action": "store", "content": "Key: " + SK}, {"action": "search", "query": "x"}]})
        self.assertEqual(result["action"], "block")
        self.assertIn("a secret was found in memory", result["message"])
        self.assertIn("api-key (line 1), field operations[0].content", result["message"])
        self.assertNotIn(SK, result["message"])
        self.assertEqual(self.read_events()[-1]["rule"], "T1")

    def test_memory_medium_confidence_is_blocked_with_the_allow_hint(self):
        result = self.call_pre("memory", {"operations": [{"content": MED}]})
        self.assertEqual(result["action"], "block")
        self.assertIn("credential (line 1), field operations[0].content", result["message"])
        self.assertIn("allow.txt", result["message"])

    def test_memory_with_clean_missing_or_malformed_operations_passes(self):
        for args in ({"operations": [{"content": "A note without secrets"}]}, {"operations": []}, {}, {"operations": "not a list"},
                     {"operations": ["not a dict", 42, None]}, {"operations": [{"content": 123}], "other": "text"}):
            with self.subTest(args=args):
                self.assertIsNone(self.call_pre("memory", args))
        self.assertEqual(self.read_events(), [])

    def test_fact_store_content_is_checked_like_a_file(self):
        result = self.call_pre("fact_store", {"content": "key " + SK})
        self.assertEqual(result["action"], "block")
        self.assertIn("a secret was found in fact_store", result["message"])
        self.assertIn("api-key (line 1), field content", result["message"])
        self.assertIn("BLOCK", self.call_pre("fact_store", {"content": MED})["message"])
        self.assertIsNone(self.call_pre("fact_store", {"content": "The agent answers the owner in English"}))
        self.assertIsNone(self.call_pre("fact_store", {}))

    def test_skill_manage_operations_are_checked_field_by_field(self):
        args = {"operations": [{"action": "patch", "name": "x", "old_string": "K = '" + SK + "'", "new_string": "K = '" + SK + "'"},
                              {"action": "write_file", "name": "x", "file_path": "references/api.md", "file_content": "key: " + TG},
                              {"action": "create", "name": "y", "content": MED}]}
        result = self.call_pre("skill_manage", args)
        self.assertEqual(result["action"], "block")
        for needle in ("a secret was found in skill_manage", "api-key (line 1), field operations[0].new_string",
                       "telegram-bot-token (line 1), field operations[1].file_content"):
            self.assertIn(needle, result["message"])
        self.assertNotIn("operations[0].old_string", result["message"])  # removal text is not scanned, same as patch
        self.assertEqual(self.call_pre("skill_manage", {"operations": [{"action": "create", "name": "y", "content": MED}]})["action"], "block")
        self.assertIsNone(self.call_pre("skill_manage", {"operations": [{"action": "patch", "name": "x", "old_string": "a", "new_string": "b"}]}))
        self.assertIsNone(self.call_pre("skill_manage", {"operations": {"name": "x"}, "operations[0]": "junk"}))

    def test_delegate_task_blocks_high_confidence_only(self):
        result = self.call_pre("delegate_task", {"tasks": [{"goal": "Check this key " + SK, "context": "file " + TILDE + "keys.txt"}]})
        self.assertEqual(result["action"], "block")
        self.assertIn("a secret was found in delegate_task", result["message"])
        self.assertIn("api-key (line 1), field tasks[0].goal", result["message"])
        self.assertNotIn(SK, result["message"])
        self.assertIsNone(self.call_pre("delegate_task", {"tasks": [{"context": "an example from the documentation: " + MED}]}))
        self.assertIsNone(self.call_pre("delegate_task", {"tasks": [{"goal": "Rewrite the plugin README"}]}))
        self.assertIsNone(self.call_pre("delegate_task", {"tasks": "not a list"}))
        self.assertIsNone(self.call_pre("delegate_task", {}))

    def test_rule_switched_off_lets_the_nested_tools_through(self):
        self.write_config(block_secret_writes=False)
        self.assertIsNone(self.call_pre("memory", {"operations": [{"content": "key " + SK}]}))
        self.assertIsNone(self.call_pre("skill_manage", {"operations": [{"content": MED}]}))


class ProviderFamiliesThroughTheHooks(Hooks):
    """Every high-confidence family is masked in the reply and blocked in delegate_task; the newer
    medium-confidence keys are masked in the reply and block file edits (delegate_task passes medium
    confidence by policy: task texts may quote documentation)."""

    def test_every_high_family_is_masked_in_the_reply_and_blocked_in_delegate_task(self):
        samples = list(HIGH_SAMPLES.items()) + [("private-key", PGP_PRIVATE_KEY)]
        samples += [(type_name, sample) for type_name, extra in EXTRA_SAMPLES.items() for sample in extra]
        for expected_type, sample in samples:
            with self.subTest(type=expected_type, sample=sample[:5]):
                out = self.call_transform("Here: " + sample + "\ntake it.")
                self.assertIsNotNone(out)
                self.assertIn(f"[SECRET {expected_type} masked]", out)
                self.assertNotIn(sample, out)
                result = self.call_pre("delegate_task", {"tasks": [{"goal": "check " + sample}]})
                self.assertEqual(result["action"], "block")
                self.assertIn(expected_type, result["message"])
                self.assertNotIn(sample, result["message"])
                self.assertNotIn(sample[len(sample) // 3:], json.dumps(self.read_events(), ensure_ascii=False))

    def test_new_medium_keys_are_masked_in_the_reply_and_block_file_edits(self):
        for entry, value in MEDIUM_SAMPLES[6:]:
            text = medium(entry)
            with self.subTest(text=text):
                out = self.call_transform("Note: " + text + " end")
                self.assertIn("[SECRET credential masked]", out)
                self.assertNotIn(value, out)
                self.assertEqual(self.call_pre("write_file", {"path": "/tmp/a.md", "content": text})["action"], "block")
                self.assertIsNone(self.call_pre("delegate_task", {"tasks": [{"context": text}]}))


class PreToolCallPrivatePaths(Hooks):
    def test_web_search_with_home_path_is_blocked_with_an_explanation(self):
        result = self.call_pre("web_search", {"query": "fix error in " + HOME_DIR + "/Library/App"})
        self.assertEqual(result["action"], "block")
        self.assertIn("T2", result["message"])
        self.assertIn("web_search", result["message"])
        self.assertIn(f'"{HOME_PREFIX}" (line 1)', result["message"])
        self.assertIn("Reformulate", result["message"])
        self.assertEqual(self.read_events()[-1]["rule"], "T2")

    def test_web_extract_urls_are_checked_individually(self):
        result = self.call_pre("web_extract", {"urls": ["https://example.com/a", "https://example.com/?q=" + TILDE + SETTINGS_DIR + "/config.yaml"], "char_limit": 5000})
        self.assertEqual(result["action"], "block")
        self.assertIn("urls[1]", result["message"])
        self.assertIn(f'"{TILDE}"', result["message"])
        self.assertIn(f'"{SETTINGS_DIR}"', result["message"])

    def test_browser_exec_code_with_private_term(self):
        result = self.call_pre("browser_exec", {"code": "open('" + VAULT + "/notes.md')"})
        self.assertEqual(result["action"], "block")
        self.assertIn("browser_exec", result["message"])
        self.assertIn(f'"{VAULT}"', result["message"])

    def test_execute_code_with_private_path_is_blocked_as_t2(self):
        result = self.call_pre("execute_code", {"code": "from hermes_tools import web_search\nprint(web_search(query='error in " + TILDE + SETTINGS_DIR + "/config.yaml'))", "timeout_s": 60})
        self.assertEqual(result["action"], "block")
        self.assertIn("T2", result["message"])
        self.assertIn("execute_code", result["message"])
        self.assertIn(f'"{TILDE}"', result["message"])
        self.assertEqual(self.read_events()[-1]["rule"], "T2")

    def test_private_path_wins_over_a_secret_in_the_same_code(self):
        result = self.call_pre("execute_code", {"code": "web_search(query='" + HOME_DIR + "/x')\nprint('" + SK + "')"})
        self.assertIn("T2", result["message"])
        self.assertNotIn("T1", result["message"])
        self.assertNotIn(SK, result["message"])
        self.assertEqual(self.read_events()[-1]["rule"], "T2")

    def test_private_terms_txt_is_applied(self):
        (self.home / "private-terms.txt").write_text("Project Aurora\n", encoding="utf-8")
        result = self.call_pre("web_search", {"query": "project aurora release"})
        self.assertEqual(result["action"], "block")
        self.assertIn('"Project Aurora"', result["message"])

    def test_plain_web_queries_pass(self):
        for tool, args in (("web_search", {"query": "python asyncio tutorial"}),
                           ("web_extract", {"urls": ["https://docs.python.org/3/library/asyncio.html"]}),
                           ("browser_exec", {"code": "goto('https://example.com')"}),
                           ("execute_code", {"code": "from hermes_tools import web_search\nprint(web_search(query='python asyncio tutorial', limit=3))"})):
            with self.subTest(tool=tool):
                self.assertIsNone(self.call_pre(tool, args))
        self.assertEqual(self.read_events(), [])

    def test_rule_switched_off_in_config(self):
        self.write_config(block_private_paths_in_web=False)
        self.assertIsNone(self.call_pre("web_search", {"query": "see " + HOME_DIR}))
        self.assertIsNone(self.call_pre("execute_code", {"code": "print(open('" + HOME_DIR + "/x').read())"}))


class TransformLlmOutput(Hooks):
    def test_secret_is_masked_in_the_reply_and_logged_without_the_value(self):
        text = "Here is the key:\n" + TG + "\ntake it."
        self.assertEqual(self.call_transform(text), "Here is the key:\n[SECRET telegram-bot-token masked]\ntake it.")
        event = self.read_events()[-1]
        self.assertEqual((event["event"], event["type"], event["confidence"], event["line"], event["pos"]),
                         ("mask", "telegram-bot-token", "high", 2, len("Here is the key:\n")))
        self.assertNotIn(TG[11:], json.dumps(self.read_events(), ensure_ascii=False))
        self.assertEqual(os.stat(self.logs / "lim-outbound.log").st_mode & 0o777, 0o600)

    def test_medium_secret_is_masked_too(self):
        self.assertEqual(self.call_transform("api_key: " + "abcdefgh12345678"), "api_key: [SECRET credential masked]")

    def test_new_patterns_are_masked_in_the_reply(self):
        bearer = "Authorization: " + HIGH_SAMPLES["bearer-token"]
        zai = "key: " + HIGH_SAMPLES["zai-key"]
        out = self.call_transform(bearer + "\n" + zai)
        self.assertEqual(out, "Authorization: [SECRET bearer-token masked]\nkey: [SECRET zai-key masked]")
        self.assertEqual([e["type"] for e in self.read_events()], ["bearer-token", "zai-key"])

    def test_clean_short_reply_returns_none_and_logs_nothing(self):
        self.assertIsNone(self.call_transform("A short clean reply."))
        self.assertEqual(self.read_events(), [])

    def test_non_string_or_empty_payload_returns_none(self):
        self.assertIsNone(self.call_transform([{"type": "text", "text": "x"}]))
        self.assertIsNone(self.call_transform(""))

    def test_long_reply_without_record_is_held_by_the_hook(self):
        text = self.long_text(1600)
        out = self.call_transform(text)
        self.assertIn(self.crosscheck.GATE_NOTICE, out)
        self.assertEqual(self.draft_path(out).read_text(encoding="utf-8"), text)
        self.assertNotIn(text[:701], out)  # the reply itself did not go out in full
        event = self.read_events()[-1]
        self.assertEqual((event["event"], event["status"], event["session_id"]), ("crosscheck", "held", "sess-1"))

    def test_gate_switched_off_keeps_the_old_marker_through_the_hook(self):
        self.gate_off()
        text = self.long_text(1600)
        self.assertEqual(self.call_transform(text), text + self.crosscheck.NO_CHECK_MARK)
        self.assertFalse(self.held.exists())

    def test_child_session_is_not_held_by_the_hook(self):
        text = self.long_text(1600)
        self.assertEqual(self.call_transform(text, platform="subagent"), text + self.crosscheck.NO_CHECK_MARK)
        self.assertFalse(self.held.exists())

    def test_long_reply_with_ok_record_for_the_session_is_unchanged(self):
        self.add_record(session_id="sess-1")
        self.assertIsNone(self.call_transform(self.long_text(1600)))

    def test_masking_and_the_gate_work_together(self):
        text = "Here is the key:\n" + TG + "\n" + self.long_text(1550)
        out = self.call_transform(text)
        self.assertIn("[SECRET telegram-bot-token masked]", out)  # the head is masked…
        self.assertNotIn(TG[11:], out)
        self.assertIn(self.crosscheck.GATE_NOTICE, out)
        draft = self.draft_path(out).read_text(encoding="utf-8")  # …and so is the draft, which holds the whole text
        self.assertNotIn(TG[11:], draft)
        self.assertIn("[SECRET telegram-bot-token masked]", draft)
        self.assertGreater(len(draft), 1500)

    def test_rule_switches_in_config(self):
        self.write_config(mask_secrets_in_reply=False, crosscheck_marker=False)
        self.assertIsNone(self.call_transform(self.long_text(1600) + "\n" + TG))
        self.assertEqual(self.read_events(), [])


class DetectorCrash(Hooks):
    def test_crashing_detector_does_not_break_the_reply(self):
        text = self.long_text(1600)
        with mock.patch.object(self.secrets, "find_secrets", side_effect=RuntimeError("boom")):
            out = self.call_transform(text)
            self.assertIn(self.crosscheck.GATE_NOTICE, out)  # masking failed open, the gate still holds the draft
            self.assertEqual(self.draft_path(out).read_text(encoding="utf-8"), text)
            self.assertIsNone(self.call_transform("short reply"))
        self.assertEqual([e["event"] for e in self.read_events()], ["error", "crosscheck", "error"])

    def test_crashing_crosscheck_lookup_keeps_the_masked_reply(self):
        text = self.long_text(1600) + "\nHere: " + TG
        with mock.patch.object(self.crosscheck, "lookup", side_effect=RuntimeError("boom")):
            self.assertEqual(self.call_transform(text), self.long_text(1600) + "\nHere: [SECRET telegram-bot-token masked]")
        self.assertEqual([e["event"] for e in self.read_events()], ["mask", "error"])

    def test_crashing_pre_tool_call_fails_open_and_logs_the_error(self):
        with mock.patch.object(self.secrets, "find_secrets", side_effect=RuntimeError("boom")):
            self.assertIsNone(self.call_pre("write_file", {"path": "/tmp/a", "content": "anything " + SK}))
            self.assertIsNone(self.call_pre("terminal", {"command": "ls"}))
            self.assertIsNone(self.call_pre("execute_code", {"code": "print(1)"}))
        self.assertEqual([(e["event"], e["where"], e["tool"], e["error"]) for e in self.read_events()],
                         [("error", "pre_tool_call", "write_file", "RuntimeError"),
                          ("error", "pre_tool_call", "terminal", "RuntimeError"),
                          ("error", "pre_tool_call", "execute_code", "RuntimeError")])
        self.assertNotIn(SK, json.dumps(self.read_events(), ensure_ascii=False))

    def test_a_crash_in_the_path_detector_fails_open_too(self):
        with mock.patch.object(self.paths, "find_private_terms", side_effect=RuntimeError("boom")):
            self.assertIsNone(self.call_pre("web_search", {"query": "see " + HOME_DIR}))
        self.assertEqual([(e["event"], e["tool"], e["error"]) for e in self.read_events()], [("error", "web_search", "RuntimeError")])

    def test_a_healthy_check_after_a_crash_blocks_again(self):
        with mock.patch.object(self.secrets, "find_secrets", side_effect=RuntimeError("boom")):
            self.assertIsNone(self.call_pre("terminal", {"command": "key " + TG}))
        self.assertEqual(self.call_pre("terminal", {"command": "key " + TG})["action"], "block")

    def test_crash_in_t1_for_a_tool_that_passed_t2_fails_open(self):
        def read_lines(path):
            if path.name == "allow.txt":
                raise RuntimeError("boom")
            return []
        with mock.patch.object(self.plugin, "read_lines", side_effect=read_lines):
            self.assertIsNone(self.call_pre("browser_exec", {"code": "fill('#k', '" + SK + "')"}))
        self.assertEqual([(e["event"], e["tool"]) for e in self.read_events()], [("error", "browser_exec")])

    def test_a_crashing_secret_detector_does_not_weaken_t2(self):
        with mock.patch.object(self.secrets, "find_secrets", side_effect=RuntimeError("boom")):
            result = self.call_pre("browser_exec", {"code": "goto('file://" + HOME_DIR + "/x'); fill('#k', '" + SK + "')"})
        self.assertIn("T2", result["message"])
        self.assertNotIn(SK, result["message"])
        self.assertEqual([e["event"] for e in self.read_events()], ["block"])


if __name__ == "__main__":
    unittest.main()
