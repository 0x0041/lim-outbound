"""Rule K8: the long-reply marker, the cross-check journal lookup and the gate that holds an unchecked reply."""
import json
import os
import time
import unittest
from pathlib import Path
from unittest import mock

from _loader import LimCase

OK, FAILED, EXEMPT = "ok", "failed", "exempt"


def reference_kinds(lines):
    """The straightforward fence scan (one forward search per opening fence) — the single-pass scanner
    must agree with it line for line."""
    kinds = ["text"] * len(lines)
    index = 0
    while index < len(lines):
        stripped = lines[index].lstrip()
        marker = LimCase.plugin.crosscheck._FENCE.match(stripped) if LimCase.plugin else None
        if marker:
            fence = marker.group(1)
            closing = next((j for j in range(index + 1, len(lines))
                            if (m := LimCase.plugin.crosscheck._FENCE.match(lines[j].lstrip())) and m.group(1)[0] == fence[0]
                            and len(m.group(1)) >= len(fence) and not lines[j].lstrip()[m.end():].strip()), None)
            if closing is not None:
                kinds[index:closing + 1] = ["code"] * (closing + 1 - index)
                index = closing + 1
                continue
        elif stripped.startswith("MEDIA:"):
            kinds[index] = "media"
        index += 1
    return kinds


class VisibleText(LimCase):
    def test_fenced_code_blocks_and_media_lines_are_not_counted(self):
        text = "Intro.\n```python\nprint('x' * 500)\n```\nMEDIA:/tmp/shot.png\nOutro.\n~~~\n" + "y" * 300 + "\n~~~\nTail."
        self.assertEqual(self.crosscheck.visible_text(text), "Intro.\nOutro.\nTail.")
        self.assertEqual(self.crosscheck.media_lines(text), ["MEDIA:/tmp/shot.png"])

    def test_unclosed_fence_hides_nothing(self):
        self.assertEqual(self.crosscheck.visible_text("Keep.\n```\ndropped"), "Keep.\n```\ndropped")

    def test_closing_fence_with_a_tail_does_not_close(self):
        text = "Intro.\n```python\nx = 1\n``` and more text\nOutro."
        self.assertEqual(self.crosscheck.visible_text(text), text)  # nothing after the open fence is hidden
        self.assertEqual(self.crosscheck.visible_text("Intro.\n```python\nx = 1\n```\nand more text"), "Intro.\nand more text")
        self.assertEqual(self.crosscheck.media_lines("```python\nMEDIA:/inside.png\n```\nMEDIA:/after.png"), ["MEDIA:/after.png"])

    def test_inline_mentions_of_media_are_kept(self):
        self.assertEqual(self.crosscheck.visible_text("The MEDIA: prefix is stripped only at line start."), "The MEDIA: prefix is stripped only at line start.")

    def test_length_counts_non_whitespace_characters_only(self):
        self.assertEqual(self.crosscheck.visible_length("\n" * 3000), 0)
        self.assertEqual(self.crosscheck.visible_length(" " * 3000 + "\t\r\n"), 0)
        self.assertEqual(self.crosscheck.visible_length("Paragraph.\n\nMore.\n"), len("Paragraph.More."))


class Threshold(LimCase):
    def test_1499_chars_are_left_alone_and_1501_are_marked(self):
        self.gate_off()
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1499), session_id="s"), self.long_text(1499))
        marked = self.crosscheck.mark_if_unchecked(self.long_text(1501), session_id="s")
        self.assertEqual(marked, self.long_text(1501) + self.crosscheck.NO_CHECK_MARK)
        self.assertEqual(marked.count("Cross-check"), 1)

    def test_threshold_is_taken_from_config(self):
        self.write_config(crosscheck_threshold_chars=100, crosscheck_gate=False)
        self.assertTrue(self.crosscheck.mark_if_unchecked(self.long_text(101)).endswith(self.crosscheck.NO_CHECK_MARK))
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(100)), self.long_text(100))

    def test_length_counts_text_without_code_blocks(self):
        self.gate_off()
        prose = self.long_text(1500)
        with_code = prose + "\n```sql\nSELECT 1;\n```\n"
        self.assertEqual(self.crosscheck.mark_if_unchecked(with_code), with_code)
        one_more = self.long_text(1501) + "\n```sql\nSELECT 1;\n```\n"
        self.assertEqual(self.crosscheck.mark_if_unchecked(one_more), one_more + self.crosscheck.NO_CHECK_MARK)

    def test_short_reply_writes_nothing_to_the_log(self):
        self.crosscheck.mark_if_unchecked(self.long_text(200), session_id="s")
        self.assertEqual(self.read_events(), [])


class Records(LimCase):
    def test_no_record_adds_the_marker_and_logs_it(self):
        self.gate_off()
        marked = self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1")
        self.assertTrue(marked.endswith(self.crosscheck.NO_CHECK_MARK))
        events = self.read_events()
        self.assertEqual(len(events), 1)
        self.assertEqual((events[0]["event"], events[0]["length"], events[0]["record"], events[0]["record_id"],
                          events[0]["status"], events[0]["session_id"]), ("crosscheck", 1600, None, None, "absent", "s1"))

    def test_ok_record_for_the_same_session_adds_nothing(self):
        self.add_record(session_id="s1", record_id="abc123")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"), self.long_text(1600))
        events = self.read_events()
        self.assertEqual((events[0]["record"], events[0]["record_id"], events[0]["status"], events[0]["marker"]), (True, "abc123", OK, False))

    def test_failed_record_adds_the_reason(self):
        self.add_record(status=FAILED, session_id="s1", reason="the checker did not answer")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"),
                         self.long_text(1600) + "\n\n> ⚠ Cross-check failed: the checker did not answer")
        self.assertEqual(self.read_events()[0]["status"], FAILED)

    def test_exempt_record_adds_no_marker_but_logs_the_reason(self):
        self.add_record(kind=EXEMPT, status=EXEMPT, session_id="s1", reason="answer from a single source")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"), self.long_text(1600))
        events = self.read_events()
        self.assertEqual((events[0]["status"], events[0]["marker"]), (EXEMPT, False))
        self.assertEqual(events[0]["message"], "long reply sent without a cross-check: answer from a single source")

    def test_record_older_than_30_minutes_is_ignored(self):
        self.gate_off()
        self.add_record(session_id="s1", age_minutes=31)
        self.assertTrue(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1").endswith(self.crosscheck.NO_CHECK_MARK))
        self.add_record(session_id="s1", age_minutes=29, record_id="fresh")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"), self.long_text(1600))

    def test_other_session_record_does_not_count(self):
        self.gate_off()
        self.add_record(session_id="someone-else")
        self.assertTrue(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="me").endswith(self.crosscheck.NO_CHECK_MARK))

    def test_without_a_session_any_fresh_record_counts(self):
        self.add_record(session_id="someone-else")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id=""), self.long_text(1600))

    def test_record_written_without_session_counts_for_any_session(self):
        self.add_record(session_id=None)
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="me"), self.long_text(1600))

    def test_sessionless_record_counts_for_ten_minutes_only(self):
        self.gate_off()
        self.add_record(session_id=None, age_minutes=11, record_id="stale")
        self.assertTrue(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="me").endswith(self.crosscheck.NO_CHECK_MARK))
        self.assertEqual(self.read_events()[-1]["record_id"], None)
        self.add_record(session_id=None, age_minutes=10, record_id="edge")
        self.assertTrue(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="me").endswith(self.crosscheck.NO_CHECK_MARK))
        self.add_record(session_id=None, age_minutes=9, record_id="fresh")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="me"), self.long_text(1600))
        events = self.read_events()
        self.assertEqual((events[-1]["record_id"], events[-1]["record_session"], events[-1]["status"]), ("fresh", None, OK))

    def test_short_window_does_not_touch_session_bound_records(self):
        self.add_record(session_id="me", age_minutes=29, record_id="bound")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="me"), self.long_text(1600))
        self.assertEqual(self.read_events()[-1]["record_session"], "me")

    def test_sessionless_record_is_brief_even_when_the_hook_has_no_session(self):
        self.gate_off()
        self.add_record(session_id=None, age_minutes=11)
        self.assertTrue(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="").endswith(self.crosscheck.NO_CHECK_MARK))

    def test_newest_record_wins(self):
        self.add_record(status=FAILED, session_id="s1", reason="old failure", age_minutes=10, record_id="old")
        self.add_record(session_id="s1", age_minutes=1, record_id="new")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"), self.long_text(1600))
        self.assertEqual(self.read_events()[0]["record_id"], "new")

    def test_same_second_failed_then_ok_the_later_line_wins(self):
        self.same_second(dict(status=FAILED, session_id="s1", reason="a crash"), dict(status=OK, session_id="s1", record_id="later"))
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"), self.long_text(1600))
        self.assertEqual(self.read_events()[0]["record_id"], "later")

    def test_same_second_ok_then_sessionless_failed_marks_the_reply(self):
        self.same_second(dict(session_id="s1", record_id="first"), dict(status=FAILED, session_id=None, reason="no access", record_id="later"))
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"),
                         self.long_text(1600) + "\n\n> ⚠ Cross-check failed: no access")
        self.assertEqual(self.read_events()[0]["record_id"], "later")

    def test_status_compares_strictly_uppercase_ok_is_not_ok(self):
        self.add_record(status="OK", session_id="s1", record_id="upper")
        self.assertEqual(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1"),
                         self.long_text(1600) + "\n\n> ⚠ Cross-check failed: no reason given")
        self.assertEqual((self.read_events()[0]["status"], self.read_events()[0]["record_id"]), (FAILED, "upper"))

    def test_broken_lines_are_skipped(self):
        self.gate_off()
        self.journal.parent.mkdir(parents=True, exist_ok=True)
        self.journal.write_text("not json\n[1, 2]\n{\"kind\": \"crosscheck\", \"status\": \"ok\", \"ts\": \"garbage\"}\n", encoding="utf-8")
        self.assertTrue(self.crosscheck.mark_if_unchecked(self.long_text(1600), session_id="s1").endswith(self.crosscheck.NO_CHECK_MARK))


class Gate(LimCase):
    """A long reply without any record is not sent in full: a draft file plus a short notice replace it."""

    def hold(self, text, session_id="abcdef1234", **overrides):
        return self.crosscheck.mark_if_unchecked(text, session_id=session_id, **overrides)

    def held_files(self):
        return sorted(self.held.iterdir()) if self.held.exists() else []

    def test_short_reply_is_left_alone_and_no_draft_folder_is_created(self):
        self.assertEqual(self.hold(self.long_text(200)), self.long_text(200))
        self.assertEqual(self.held_files(), [])
        self.assertFalse(self.held.exists())

    def test_long_reply_without_record_is_held_with_a_draft_file(self):
        text = self.long_text(1900, prefix="Word ")  # spaces make word boundaries; letters exceed the threshold
        out = self.hold(text)
        head, notice, media = out.split("\n\n")
        self.assertEqual(notice, self.crosscheck.GATE_NOTICE)
        self.assertTrue(media.startswith("MEDIA:"))
        path = self.draft_path(out)
        self.assertTrue(path.is_absolute())
        self.assertEqual(path.parent, self.held)
        self.assertRegex(path.name, r"^\d{8}-\d{6}-abcdef12\.md$")  # time stamp + first 8 characters of the session id
        self.assertEqual(path.read_text(encoding="utf-8"), text)  # the draft carries the full text
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.held).st_mode & 0o777, 0o700)
        self.assertTrue(text.startswith(head))  # the notice opens with the start of the reply…
        self.assertLessEqual(len(head), 700)  # …no longer than the head size…
        self.assertTrue(text[len(head)].isspace())  # …cut at a boundary, not inside a word
        self.assertNotIn("Cross-check was not performed", out)
        event = self.read_events()[-1]
        self.assertEqual((event["event"], event["status"], event["marker"], event["held_file"], event["session_id"]),
                         ("crosscheck", "held", True, path.name, "abcdef1234"))
        self.assertNotIn(text[:50], json.dumps(self.read_events(), ensure_ascii=False))  # the journal carries no reply text
        self.assertEqual(sorted(event), ["event", "held_file", "length", "marker", "record", "record_id", "session_id", "status", "ts"])

    def test_head_is_cut_after_a_paragraph_or_a_line(self):
        paragraphs = "Paragraph one. " * 20 + "\n\n" + "Paragraph two. " * 200
        head = self.hold(paragraphs).split("\n\n")[0]
        self.assertEqual(head, ("Paragraph one. " * 20).rstrip())
        lines = "\n".join(f"Line {i} with some text." for i in range(100))
        head = self.hold(lines).split("\n\n")[0]
        self.assertTrue(lines.startswith(head))
        self.assertEqual(lines[len(head)], "\n")

    def test_head_without_any_boundary_is_cut_at_the_limit(self):
        self.assertEqual(self.hold("x" * 1600).split("\n\n")[0], "x" * 700)

    def test_head_size_comes_from_config_and_stays_below_the_threshold(self):
        self.write_config(crosscheck_gate_head_chars=120)
        text = self.long_text(1900, prefix="Word ")
        head = self.hold(text).split("\n\n")[0]
        self.assertLessEqual(len(head), 120)
        self.assertEqual(text[len(head)], " ")
        self.write_config(crosscheck_gate_head_chars=5000)
        head = self.hold(text).split("\n\n")[0]
        self.assertLess(len(head), 1500)

    def test_long_reply_with_ok_or_exempt_record_is_unchanged(self):
        text = self.long_text(1600)
        self.add_record(session_id="abcdef1234", record_id="r-ok", age_minutes=2)
        self.assertEqual(self.hold(text), text)
        self.add_record(kind=EXEMPT, status=EXEMPT, session_id="abcdef1234", reason="work progress", record_id="r-exempt")
        self.assertEqual(self.hold(text), text)
        self.assertEqual([e["status"] for e in self.read_events()], [OK, EXEMPT])
        self.assertEqual(self.held_files(), [])

    def test_failed_record_sends_the_full_text_with_its_marker(self):
        self.add_record(status=FAILED, session_id="abcdef1234", reason="the checker did not answer")
        text = self.long_text(1600)
        self.assertEqual(self.hold(text), text + "\n\n> ⚠ Cross-check failed: the checker did not answer")
        self.assertEqual(self.held_files(), [])

    def test_unavailable_draft_folder_sends_the_full_text_with_the_old_marker(self):
        self.write_config(held_dir=str(self.home / "config.json" / "held"))  # a file where the folder must be
        text = self.long_text(1600)
        self.assertEqual(self.hold(text), text + self.crosscheck.NO_CHECK_MARK)
        self.assertEqual([(e["event"], e.get("step"), e.get("error"), e.get("gate")) for e in self.read_events()],
                         [("error", "held", "NotADirectoryError", None), ("crosscheck", None, None, "failed")])

    def test_gate_switched_off_in_config_keeps_the_old_marker(self):
        self.gate_off()
        text = self.long_text(1600)
        self.assertEqual(self.hold(text), text + self.crosscheck.NO_CHECK_MARK)
        event = self.read_events()[-1]
        self.assertEqual((event["gate"], event["reason"]), ("skipped", "config"))
        self.assertEqual(self.held_files(), [])

    def test_delegated_child_and_kanban_worker_sessions_are_not_gated(self):
        text = self.long_text(1600)
        marked = text + self.crosscheck.NO_CHECK_MARK
        self.assertEqual(self.hold(text, platform="subagent"), marked)
        with mock.patch.dict(os.environ, {"HERMES_DELEGATED_CHILD_CONTEXT": "/boards/root"}):
            self.assertEqual(self.hold(text, platform="cli"), marked)
        with mock.patch.dict(os.environ, {"HERMES_SESSION_SOURCE": "kanban"}):
            self.assertEqual(self.hold(text, platform="cli"), marked)
        self.assertEqual([(e["gate"], e["reason"]) for e in self.read_events()],
                         [("skipped", "platform:subagent"), ("skipped", "env:delegated_child"), ("skipped", "env:kanban_worker")])
        self.assertEqual(self.held_files(), [])
        self.assertIn(self.crosscheck.GATE_NOTICE, self.hold(text, platform="cli"))  # the main session is gated

    def test_child_markers_are_typed_not_guessed(self):
        for platform, env, expected in (("subagent", {}, "platform:subagent"), ("SUBAGENT", {}, "platform:subagent"),
                                        ("cli", {"HERMES_DELEGATED_CHILD_CONTEXT": "1"}, "env:delegated_child"),
                                        ("cli", {"HERMES_DELEGATED_CHILD_CONTEXT": ""}, None), ("cli", {"HERMES_SESSION_SOURCE": "kanban"}, "env:kanban_worker"),
                                        ("cli", {"HERMES_SESSION_SOURCE": "Kanban "}, "env:kanban_worker"), ("cli", {"HERMES_SESSION_SOURCE": "tui"}, None),
                                        ("cli", {"HERMES_KANBAN_TASK": "t-1"}, None), ("cli", {}, None), ("", {}, None)):
            with self.subTest(platform=platform, env=env):
                self.assertEqual(self.crosscheck.skip_reason(platform, dict(env)), expected)
                self.assertEqual(self.crosscheck.is_child_or_worker(platform, dict(env)), expected is not None)

    def test_unclosed_fence_does_not_hide_the_rest_of_a_long_reply(self):
        for text in ("```\n" + self.long_text(4000), "~~~\n" + self.long_text(4000),
                     self.long_text(800) + "\n```\n" + self.long_text(3000) + "\n``` and a tail\n"):
            with self.subTest(text=text[:12]):
                self.assertIn(self.crosscheck.GATE_NOTICE, self.hold(text))
        self.assertEqual(len(self.held_files()), 3)
        self.assertEqual([e["length"] for e in self.read_events()], [4003, 4003, 3814])

    def test_closed_fence_pair_is_still_not_counted(self):
        text = self.long_text(1500) + "\n```sql\n" + "SELECT 1;\n" * 200 + "```\nMEDIA:/tmp/shot.png\n"
        self.assertEqual(self.hold(text), text)
        self.assertEqual(self.read_events(), [])
        self.assertEqual(self.held_files(), [])

    def test_media_lines_of_the_cut_off_tail_follow_the_draft_line(self):
        text = self.long_text(1000) + "\n\nMEDIA:/tmp/x.png\n\n" + self.long_text(1000) + "\nMEDIA:/tmp/y.pdf\n"
        out = self.hold(text)
        self.assertEqual(out.count(self.crosscheck.GATE_NOTICE), 1)
        media = [line for line in out.splitlines() if line.startswith("MEDIA:")]
        self.assertEqual(len(media), 3)
        self.assertEqual(media[1:], ["MEDIA:/tmp/x.png", "MEDIA:/tmp/y.pdf"])  # the reply's cards, in order…
        self.assertEqual(media[0], "MEDIA:" + str(self.draft_path(out)))  # …after the draft's line
        self.assertLess(out.index(self.crosscheck.GATE_NOTICE), out.index(media[0]))
        self.assertLess(out.index(media[0]), out.index("MEDIA:/tmp/x.png"))
        self.assertEqual(self.draft_path(out).read_text(encoding="utf-8"), text)

    def test_media_line_inside_the_head_is_not_duplicated(self):
        text = "MEDIA:/tmp/a.png\n" + self.long_text(1900, prefix="Word ")
        out = self.hold(text)
        self.assertEqual(out.count("MEDIA:/tmp/a.png"), 1)
        self.assertTrue(out.startswith("MEDIA:/tmp/a.png\n"))
        self.assertEqual([line for line in out.splitlines() if line.startswith("MEDIA:")],
                         ["MEDIA:/tmp/a.png", "MEDIA:" + str(self.draft_path(out))])

    def test_media_line_inside_code_of_the_tail_is_not_moved(self):
        text = self.long_text(1000) + "\n```bash\necho MEDIA:/not-a-card.png\n```\n" + self.long_text(1000)
        out = self.hold(text)
        self.assertEqual([line for line in out.splitlines() if line.startswith("MEDIA:")],
                         ["MEDIA:" + str(self.draft_path(out))])

    def test_head_does_not_end_inside_an_open_fence(self):
        text = "Prose. " * 40 + "\n```python\n" + "value = compute(1)  # comment\n" * 200 + "```\n\n" + self.long_text(1600)
        out = self.hold(text)
        head = out.split("\n\n" + self.crosscheck.GATE_NOTICE)[0]
        self.assertEqual(head, ("Prose. " * 40).rstrip())  # cut before the fence the limit fell into
        self.assertNotIn("```", head)
        self.assertEqual(self.draft_path(out).read_text(encoding="utf-8"), text)

    def test_head_starting_with_an_open_fence_is_dropped_altogether(self):
        text = "```python\n" + "value = compute(1)  # comment\n" * 200 + "\n```\n\n" + self.long_text(1600)
        out = self.hold(text)
        self.assertTrue(out.startswith(self.crosscheck.GATE_NOTICE + "\n\nMEDIA:"))

    def test_thousands_of_stray_fences_are_scanned_in_one_pass(self):
        text = "```python\n" * 5000 + self.long_text(2000)
        started = time.perf_counter()
        out = self.hold(text)
        elapsed = time.perf_counter() - started
        self.assertIn(self.crosscheck.GATE_NOTICE, out)  # nothing after an unclosed fence is hidden
        self.assertEqual(self.read_events()[-1]["length"], 2000 + 5000 * len("```python"))
        self.assertLess(elapsed, 2.0)

    def test_single_pass_scanner_agrees_with_the_straightforward_one(self):
        cases = [["```python"] * 40 + ["after"], ["~~~"] * 20 + ["```", "x = 1", "```", "after", "```"],
                 ["```", "```python", "hidden?", "```", "after", "```"], ["````x", "```", "````", "~~~", "~~~y", "~~~"],
                 ["```", "MEDIA:/a.png", "```", "MEDIA:/b.png", "```x", "MEDIA:/c.png"], ["```x"] * 30 + ["````y"] * 30 + ["MEDIA:/d.png"],
                 ["````", "```", "x", "```", "after"]]  # an unclosed longer fence, then a closed pair of shorter ones
        for lines in cases:
            with self.subTest(lines=lines[:4]):
                self.assertEqual(self.crosscheck._kinds(lines), reference_kinds(lines))
        self.assertEqual(self.crosscheck._kinds(cases[2]), ["code", "code", "code", "code", "text", "text"])  # "after" stays visible
        self.assertEqual(self.crosscheck._kinds(cases[4]), ["code", "code", "code", "media", "text", "media"])
        self.assertEqual(self.crosscheck._kinds(cases[6]), ["text", "code", "code", "code", "text"])  # the memo must not swallow the inner pair

    def test_whitespace_alone_does_not_make_a_reply_long(self):
        self.assertEqual(self.hold("\n" * 3000), "\n" * 3000)
        self.assertEqual(self.hold(self.long_text(1500) + "\n" * 500 + " " * 500), self.long_text(1500) + "\n" * 500 + " " * 500)
        self.assertIn(self.crosscheck.GATE_NOTICE, self.hold(self.long_text(1501)))
        self.assertEqual(len(self.held_files()), 1)
        self.assertEqual([e["length"] for e in self.read_events()], [1501])

    def test_two_holds_in_the_same_second_keep_both_drafts(self):
        first, second = self.long_text(1600), self.long_text(1700)
        out1, out2 = self.hold(first), self.hold(second)
        p1, p2 = self.draft_path(out1), self.draft_path(out2)
        self.assertNotEqual(p1, p2)
        self.assertEqual((p1.read_text(encoding="utf-8"), p2.read_text(encoding="utf-8")), (first, second))

    def test_crash_inside_the_gate_never_costs_the_reply(self):
        text = self.long_text(1600)
        with mock.patch.object(self.crosscheck, "write_held", side_effect=RuntimeError("boom")):
            self.assertEqual(self.hold(text), text + self.crosscheck.NO_CHECK_MARK)
        self.assertEqual([(e["event"], e.get("step"), e.get("error")) for e in self.read_events()],
                         [("error", "gate", "RuntimeError"), ("crosscheck", None, None)])
        self.assertEqual(self.held_files(), [])

    def test_draft_folder_setting_and_its_default(self):
        self.assertEqual(self.core.held_dir_path(self.core.load_config()), self.logs / "held-replies")
        self.write_config(held_dir="~" + "/held-drafts")
        self.assertEqual(self.core.held_dir_path(self.core.load_config()), Path("~" + "/held-drafts").expanduser())
        self.write_config(held_dir=str(self.home / "elsewhere"))
        self.assertEqual(self.draft_path(self.hold(self.long_text(1600))).parent, self.home / "elsewhere")
        self.assertEqual(self.held_files(), [])

    def test_wrong_typed_gate_settings_fall_back_to_the_defaults(self):
        self.write_config(crosscheck_gate="yes", crosscheck_gate_head_chars=True, held_dir=42)
        cfg = self.core.load_config()
        self.assertEqual((cfg["crosscheck_gate"], cfg["crosscheck_gate_head_chars"], cfg["held_dir"]), (True, 700, ""))
        self.write_config(crosscheck_gate_head_chars=-5)
        self.assertEqual(self.core.load_config()["crosscheck_gate_head_chars"], 700)


if __name__ == "__main__":
    unittest.main()
