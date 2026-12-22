---
name: cross-check
description: "Use when a report or long answer is ready. Cross-check it."
version: 0.4.6
author: lim-outbound contributors
license: MIT
platforms: [macos, linux, windows]
metadata:
  hermes:
    tags: [verification, cross-check, reports, quality]
    related_skills: [research-report, grounded-citations]
---

# Cross-check before sending

## When to Use

- A research or analysis report is ready and is about to go to the owner — as a file or as a message.
- The final answer in the chat turned out long — from 1500 non-whitespace characters of text outside closed code blocks and `MEDIA:` lines; that is how the gate counts, and the answer carries claims about the subject.
- The owner asks "check", "double-check", "are you sure?" — even for a short text.

Not needed for work progress, statuses, clarifying questions, creative text and code.

A second pair of eyes in a clean context — before the text goes to the owner. The checker does not inherit the builder's context, has tools of its own and checks the whole text; a check that failed stays visible.

## What is subject to checking

- **Reports — always, in full:** research and analysis files in the research folder, the final reports of research subagents, everything that goes to the owner as "here is the report".
- **Long answers in the chat:** a final answer from 1500 non-whitespace characters of text outside closed code blocks and `MEDIA:` lines (the gate's measure), when it carries claims about the subject and not only about the work progress.
- **Not subject:** work progress (what is done, what is running), statuses, clarifying questions, creative text, code.
- **An artifact inside the answer** (a prompt, a text, a config, a snippet) goes in a closed code block — the lines inside the fences are not counted by the gate — and the visible text around it stays under the threshold: the answer goes out in full, without a check that a creative text does not need. Only an artifact goes out this way: a report with facts, numbers and verdicts is not hidden in a code block, it goes to a check.
- **The cover message — the summary of a report for the owner — is checked separately from the report, with `--target answer`.** Compression creates claims the report does not contain: a changed order of steps, a condition that contradicts a section of the report. Its own `begin`, its own `done` over its text; that record also releases it at the length gate. A fix found on the summary may be needed in the report too.

## Who checks

A subagent in a clean context (`delegate_task`). It gets exactly three things: the owner's request verbatim, the draft text as a file, the list of sources. Do not pass the correspondence, the reasoning or the builder's work progress: the text is checked, not its author's confidence. Glue a multi-file report into one draft with `===== FILE START: path =====` separators using a script file in the scratch folder; name separately what is outside the check for now (a stub file, an item "to be filled"). Above ~100 thousand characters split the report into drafts by document type — decisions (overview, checklist, verification map), source summaries, drawings — and run one checker per draft, up to three at a time: on such a volume a single checker may stop without a verdict. Check the decisions with the deepest review: that is what the owner marks.

## What and how it checks

Priority of claims:
1. recommendations with consequences — safety, money, data;
2. numbers, dates, quotes and **attribution** — to whom a word or a decision is attributed: a wording from someone else's note does not become the owner's word, and a proposal of the agent does not become the owner's decision;
3. claims about the behaviour of the system — what the gate, the plugin, the hook or the config does with such settings;
4. claims that contradict expectations or other sources.

Every claim is checked against the primary source with tools. **A claim about behaviour is verified against the code, not against the value of a setting:** find the branch that really runs in this case and show it. The value in the config is an input, not behaviour: a setting may have a master switch above it, and then the platform or local value only narrows it and switches nothing on by itself (check it in the source of the function that decides, not the one that reads the field). A claim "the system has / has no hole" without an opened code branch is not checked. A verdict per claim: `confirmed` — with a source you opened; `refuted` — with a source you opened; `unverifiable`. The checker does not evaluate style, tone or completeness. For live data set the measure: check prices and rates with a margin for daily fluctuation and state the time of your own measurement — otherwise every live number comes back `refuted` because the market moved.

**A remark without an opened source is not a remark.** This requirement, not a list of exceptions, is what keeps false remarks out.

## A long answer in the chat — the order before sending

1. **Length — by a tool, not by eye.** Before sending an answer with claims about the subject, count the non-whitespace characters of the text outside closed code blocks and `MEDIA:` lines — that is the gate's measure; an estimate "seems below the threshold" is not an assessment. The working way: the answer draft as a file in the scratch folder (`$HERMES_HOME/cache/scratch/`), then
   - an answer without code blocks and `MEDIA:` — whole: `tr -d '[:space:]' < file | wc -m`;
   - an answer with a code block — visible text only: `awk '/^```/{c=!c; next} !c' file | tr -d '[:space:]' | wc -m` (the flag `c` silences the lines inside ``` fences; do not count `MEDIA:` lines).
   Set a UTF-8 locale first (`export LC_ALL=en_US.UTF-8`): without it `wc -m` counts bytes, and a text with non-ASCII letters looks longer than it is.
   In a locked-down run (inline `python3 -c` and heredocs blocked by policy) only the pipeline form is available. Measure again after every edit: the threshold is not caught by eye, and between 1400 and 1600 characters there is one paragraph. Aim at least 5% below the threshold: your count and the gate's count may differ slightly, and an answer right at the threshold goes out by luck. A final work report with facts (test numbers, verdicts, commands for the owner) is a long answer with claims: either cut it to the threshold, or release it with an `exempt` record, or check it.
2. **Classify explicitly:** report · long answer with claims · work progress or status · question-answer. "A first look before the research" and "a quick answer to a question" are a long answer with claims when they carry facts. Work progress becomes a long answer when it carries facts about the subject (numbers, setting values, verdicts, code quotes) or a decision the owner has to make: such an answer is held by the gate in full, and the decision does not reach the owner. The decision goes into the first lines, the length is measured by item 1 and kept under the threshold by cutting the text around the decision, not the decision itself.
3. **For a long answer — one of three ways:** (a) a checker: `begin` → a subagent in a clean context → `done`; (b) cut to the threshold and mark explicitly "preliminary, not checked"; (c) `exempt --reason` — only for work progress and statuses.
4. **Your own check with tools is not a cross-check.** The checker is a separate agent in a clean context; "I verified it myself against the code" does not replace it.

## What the author does

- `refuted` — fix or withdraw the claim.
- `unverifiable` — mark "not confirmed" in the text or drop the categorical tone. A checker cannot confirm a claim of absence ("never measured", "not in any paper", "nothing was applied"): write where you looked and through which list ("the measurement report has no such metric").
- Where the text says "decided by the owner", "the owner's word" or quotes — check against the record of the day (a message, a journal) before sending: a good wording from a researcher's note easily migrates into the text as the owner's decision. What is not in the record — name it so: "a proposal of the agent, awaiting the owner's decision". The rule works both ways: without a trace of the record, lower the status, and quote the record verbatim, not from memory.
- Any edit on a remark — `refuted` or a clarification — verify yourself against the primary source before applying it, and record in the verification note what confirmed the fix. A checker's clarification may be worded wider or narrower than the author's claim: "files above 4 MB are not scanned" is both "do not enter the index at all" and "enter unchecked", and a fix along the wrong reading introduces a new error instead of a correction. An `unverifiable` caused by closed access (a guard, secrets) is removed by your own check in the same place. When the source of a refutation did not open for you or says something else, the refutation is not a fact: reword the claim so that it does not depend on the disputed place, and leave both sides in the verification note.
- A remark that refutes nothing — a clarification of a fact or of the wording — you apply yourself and note in the verification note, without spending a checker call on it. Count the same way: `refuted` is only the refuted claims; remarks without a refutation do not go into that number.
- After the edit — one repeat check of the corrected places only: to the same checker (`delegate_task` with `action: continue`; its identifier comes from the `subagent_ids` of the launch result — save it into the task note at once: the list of children shows only the running ones), as a numbered list of the corrected claims, with paths and the journal command `done … --second-pass`. When a board or pipeline hook guards delegation, put the identifier of the active card on the first line of the `continue` call's `message`: such a hook counts `continue` as a launch and rejects the call without a card (`list`, `steer`, `stop` pass without it). Keep that card active between the passes and close it after the second one: a card that is closed, blocked or sent to `triage` in between does not let the second pass start. If the second pass did not take place, the verification note says plainly that the corrections were verified by the author and not by a separate checker. No more than two checker calls per text. Until the second pass returns, do not send the owner the summary with the totals of the check (claims, confirmed, refuted, unverifiable): the pass changes them. Send a short status without conclusions about the subject. A file added to the report after the checker was launched (for example, a direction that returned later) goes to the same checker in this second pass together with the corrected places. Therefore launch the checker as soon as the main part of the report is ready and checked by you, without waiting for a late direction: the pass takes tens of minutes, and the rest is written while it runs.

## When the check did not take place

The checker crashed, the answer was not parsed, time ran out — the text goes out with the explicit marker "cross-check failed: <reason>". Never silently "clean". A report without a check journal is not considered ready. Close a failed launch with the record `lim-crosscheck failed --reason "<reason>" --session …` before a new `begin`: an open start stays in the journal, and the gate marks the next message "cross-check was not performed" even when the other checkers finished. One retry (the limit is two calls per text), in a new session. So that the checker does not stop without a verdict (a provider stops answering on a large draft), write into the assignment: the verdict and the journal record — no later than the given call or minute, what is unchecked by that moment — `unverifiable` with a reason; write the rows of `claims.tsv` as the check goes, not at the end. The subcommands of `lim-crosscheck` are `begin`, `done`, `failed`, `exempt`, `stats`, `check`; there is no separate state command — read the journal with `stats`.

## The journal

Every step goes through `lim-crosscheck` (`scripts/lim-crosscheck` of the plugin, on `PATH` or by path):

1. `lim-crosscheck begin --draft <file> --request <file or text>` — prints the ready assignment for the checker; pass it to the subagent in `context`.
2. The checker returns a JSON verdict with exactly the fields that `begin` prints (`claims_total`, `confirmed`, `refuted`, `unverifiable`, `issues` — what was refuted and by which source), and the file `claims.tsv` — one row per claim: the wording, the verdict, the source, the correct value or the reason.
3. `lim-crosscheck done --verdict <file.json>` — the record is written by the checker itself: `begin` prints this command with the parent's session identifier right in the assignment; pass the assignment to `context` in full, adding only the list of sources with the paths spelled out. After an edit and a repeat — `done … --second-pass`; on a failure — `lim-crosscheck failed --reason "…"`.

The `claims.tsv` registry and the JSON verdict are the source of the edits and the trace of the check: copy them from the scratch folder into the report's materials folder (for example `_sources/00-cross-check/`). The scratch folder is cleaned periodically, and the report would stay with a verdict that cannot be reproduced.
4. A long answer about work progress: `lim-crosscheck exempt --reason "work progress"` — no marker, but the journal keeps how many long answers went out without a check.
5. Before sending a file: `lim-crosscheck check <file>` — the secret detector and the private-path rule over the text.

The script takes the session identifier from the environment variable `HERMES_SESSION_ID`. In an unattended run or from a subagent — pass `--session <parent id>` explicitly: a child has its own identifier, and a record with it does not release the parent's answer. `--no-session` — only when there is no session at all: such a record is valid for 10 minutes.

## Teeth

The plugin `lim-outbound` adds "⚠ Cross-check was not performed" to a long answer without a record, and "⚠ Cross-check failed: <reason>" to an answer with a `failed` record. A forgotten check is visible to the owner and in the journal.

**The gate** (after any change of its rules — a live probe): a long answer of the main session without a fresh record (30 minutes) does not go out in full — the owner gets the start, the gate's notice and a card with the draft; the full text lies in `<HERMES_HOME>/logs/held-replies/<time>-<session>.md`. An `ok` or `exempt` record — the answer unchanged; `failed` — in full with the "failed" marker; a failure of the gate itself — in full, with an error in the journal. Child sessions and board workers are not held. A held answer is the signal that step 3 of the order before sending was skipped: write the check or the exemption and repeat the answer; the text is not lost. The same hook carries the gate's own insertions — the return notifications of subagents (they get the "not performed" marker): they are long and without a record by definition, so right after the gate is enabled check a live long return of a subagent; when it is held — the result lies in the draft at the path from the card.

## Quality measurement

Once a month in the skills review: `lim-crosscheck stats` — how many were checked, how many were exempted and why; from the journal — what share of remarks was confirmed and how many errors were caught.

Before the first use and after a change of the rules — a probe with planted errors: into a copy of a real report add six known errors (a number, a date, an attribution, an invented quote, an inverted claim, a non-existent source) and see how many are caught; on a clean copy — how many false remarks.

## Pitfalls

- Do not pass your own argumentation to the checker: it will agree with it, and the check turns into an approval.
- Do not accept a remark without a source, and do not argue with a remark whose source is open: fix it.
- Do not run a cross-check on statuses and work progress: their claims are about the session, tools check them, not a model.
- Give the list of sources with the abbreviations spelled out (`W/` — the code root, `H/` — the home directory, `R/` — the research folder) and with the way to read what a guard closes (`hermes config get <section>` for sections without secrets; a terminal command whose text contains a protected path — a search, stat or a read of the config file — is rejected whole by such a guard, so remove the path from the command, take the values with `hermes config get`, and read the code with a targeted `read_file` / `search_files`; the ban is not to be bypassed): otherwise the key claims come back `unverifiable` and have to be removed one by one. Spell out the data for a recalculation the same way — what is in the columns, in which units, whose side is in the export, which parameters of the source do not filter — and list what the checker must recalculate itself from the raw data — by its own calculation, not by comparing with the author's listing (labels in someone else's listing get mixed up, and only a recalculation catches it): without it the recalculation runs along the wrong reading, and correct numbers come back `refuted`.
- If the research ran under a ban on automated access to certain sites, name those sites in the checker's assignment and tell it to check against the saved pages: it does not inherit the ban from the author, and it has the tools to go there.
- Recount the numbers and verdicts announced by the author or by an executor from the raw files with a Python script that reads them as UTF-8, not with `grep -c` / `wc`: without a UTF-8 locale these count bytes, and a pattern with non-ASCII letters or a dot gives a wrong number of lines without an error. Compare the number in the draft with the number of parsed records, not with the total of someone else's report.
- `begin --request` with a long text (more than ~255 characters) fails with `OSError: File name too long`: the script first checks whether it is a file. Write the owner's request into a file in the scratch folder and pass the path; give the checker the same text verbatim in `context`.
- "A first look" before the research and a quick answer to a question are also long answers with claims: either launch a checker, or cut to the threshold and mark explicitly "preliminary, not checked". The plugin's marker on such an answer is not false: a first look carries factual errors as easily as a report does.
- The check delays the answer: tell the owner about it in advance.
- A report or a long answer with `MEDIA:` cards without a record is held by the gate — the owner gets only the start and the draft. Before sending such an answer, write the check (`done`) or the exemption (`exempt --reason`) instead of cutting the text.
- An explanatory answer (question-answer) that crossed the threshold is usually cheaper to cut than to take to a check — but cutting does not cancel the decision about the check: the gate counts the length only, and a trimmed answer goes out without a record and without a marker. Decide explicitly — either a checker, or the marker "preliminary, not checked"; only text without claims about the subject goes out silently. An answer held twice in a row is not an accident but a sign that step 3 is skipped systematically: after sending, check the journal (`lim-crosscheck stats`).
- Repeat a held answer that carries a decision for the owner not with the same text but with a short one: the decision in the first lines, the facts in one or two lines, the rest — "checked, recorded" and the path to the draft (the owner opens the full text from the card). Repeating the long text is a repeat of the hold, not a repeat of the answer.
- Your own finding about the system does not become a conclusion because you found it: verify a found setting value against the code that decides by it, before reporting to the owner. Otherwise the decision rests on a false premise.
- Launch the checker after your own check of the claims: what you could remove with ten commands must not cost a separate round; yours — as a group of the registry with addresses and quotes, so that the checker has a source (the order is in the `checking-claims` reference of the `research-report` skill, when it is installed).
- Build the draft of the repeat check from the fragments actually replaced (the edit script returns the old and the new text), not by selecting lines by prefixes typed from memory: the mask skips the corrected places (another first word of the line, the item's code typed in bold), and they stay unchecked; compare the count of fragments in the draft with the number of replacements.
