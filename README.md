# lim-outbound — outbound control for a Hermes Agent assistant

`lim-outbound` is a hook-only plugin for [Hermes Agent](https://github.com/NousResearch/hermes-agent): it registers no
tools, calls no model and runs entirely on two stock hooks (`ctx.register_hook`). It enforces three technical rules
on everything that leaves the assistant:

| Rule | What it does | Hook | Config key |
|---|---|---|---|
| T1 secrets → reply | every match in the final reply is replaced with `[SECRET <type> masked]` | `transform_llm_output` | `mask_secrets_in_reply` |
| T1 secrets → write | blocks `write_file` (`content`), `patch` (`new_string`), `terminal` (`command`), `execute_code` (`code`), `browser_exec` (`code`), `fact_store` (`content`); list arguments: `memory` and `skill_manage` → `operations[].content` (+ `new_string`, `file_content` for `skill_manage`), `delegate_task` → `tasks[].context`, `tasks[].goal` | `pre_tool_call` | `block_secret_writes` |
| T2 private data → web | blocks `web_search` (`query`), `web_extract` (`urls`), `browser_exec` (`code`), `execute_code` (`code` — only when the code itself reaches the web; local code that merely mentions a home path passes) | `pre_tool_call` | `block_private_paths_in_web` |
| K8 cross-check | a long reply without a fresh cross-check record is **not sent in full**: the complete text is saved as a draft (mode 0600) and the reply is replaced by its start, a notice and a `MEDIA:<draft file>` card; with a `failed` record the text goes out in full with a marker naming the reason | `transform_llm_output` | `crosscheck_marker`, `crosscheck_threshold_chars` (1500), `crosscheck_gate` (true), `crosscheck_gate_head_chars` (700), `held_dir` (empty = `<logs>/held-replies`) |

A tool that appears in both the T1 and the T2 rows (`browser_exec`, `execute_code`) is checked by T2 first and then
by T1; the journal names the rule whose check fired.

The plugin is **fail-open by design**: a crash inside its own checks never blocks a tool and
never withholds a reply. See [Failure behaviour](#failure-behaviour-fail-open).

## What exactly is blocked or checked

### T1 — secrets (`limoutbound/secrets.py`, pattern based, no model)

- **High confidence** — hard credentials by shape (`HIGH_PATTERNS`): Telegram bot token, OpenAI-style `sk-…`,
  Anthropic `sk-ant-…`, GitHub `ghp_` / `gho_` / `ghu_` / `ghs_` / `ghr_…` and `github_pat_…`, GitLab `glpat-…`,
  AWS `AKIA…`, Slack `xox?-…` (bot, user, app, refresh, workspace, session), Google API `AIza…`, Google OAuth
  `GOCSPX-…` / `GOCSPx-…`, JWT, PEM keys (OpenSSH / RSA / EC / PKCS#8) and PGP `PRIVATE KEY BLOCK`, Z.AI `32hex.16`,
  `Bearer …`, xAI `xai-…`, Groq `gsk_…`, Hugging Face `hf_…`, Stripe `sk_live_` / `rk_live_…`, Discord
  `id.secret.token`, PyPI `pypi-…`, Twilio `SK` + 32 hex, npm `npm_…`, SendGrid `SG.…`, Shopify `shpat_` / `shpca_` /
  `shppa_` / `shpss_…`, URL with credentials (`scheme://<user>:<password>@host`). Blocks **everywhere**: file edits,
  commands, code, memory, task texts; masked in the reply.
- **Medium confidence** — an assignment `key: value` / `key=value` whose value is 8+ characters: `password`,
  `passwd`, `pwd`, `passphrase`, `pass`, `secret`, `token`, `api_key`, `private_key`, `AccountKey` (base64, slashes
  allowed), `database_url` (English keys only — add your language in `limoutbound/secrets.py`); `auth: …` / `auth=…` and
  `pass: …` / `pass=…` only with a credential-shaped value (12+ characters with a letter and a digit). An ordinary
  8+ letter word after `password:` counts too — it is masked and its write is blocked. Blocks **file edits and
  durable stores** (`write_file`, `patch`, `fact_store`, `memory`, `skill_manage`). In `terminal`, `execute_code`,
  `browser_exec` it does not block — code and commands legitimately contain `password=…` (tests, examples, parsers);
  in `delegate_task` it does not block either — task texts quote documentation such as `api_key=…` (high confidence
  does block there: a secret in a task spreads through the journals and conversations of the children).
- **Not secrets**: hex digests of 32–64 characters, paths, `${VAR}` / `%VAR%` / `<placeholder>` references, code
  with brackets, bare variable names, values shorter than 8 characters.
- Block messages name the type, the line and the field — never the value:
  `BLOCKED by lim-outbound (T1): a secret was found in write_file: api-key (line 3), field content. …`;
  for list arguments the field looks like `operations[1].file_content` or `tasks[0].goal`. A medium-confidence block
  carries a hint to add a false positive to the allow file.
- The detector catches **accidental leakage by shape, not masquerade**: a value that matches no known form goes
  out as is. Everything it does not see is listed under [Known limitations](#known-limitations).

### T2 — private paths and terms (`limoutbound/paths.py`)

- Built-in markers, always on (`BUILTIN_TERMS`; spelled in the source as assembled pieces so that the plugin's own
  files pass its own detector and the release gate): the macOS home-directory prefix, the tilde shortcut (tilde
  followed by a slash), the Obsidian note-vault folder name, the Hermes settings folder name, the legacy dot-lim
  state folder name with its slash. Built-ins are case-sensitive: a URL path segment in lowercase is not a home
  directory.
- `private-terms.txt` adds names and phrases, one per line, matched literally and case-insensitively: a user name,
  project code names, an employer — anything a web query must not carry. Start from
  [`examples/private-terms.example.txt`](examples/private-terms.example.txt).
- `execute_code` counts as a web query only when the code itself reaches the web: a call to the web tools, a
  non-local `http(s)://` URL, or a `curl` / `wget`. Calls to the machine's own services (`127.0.0.1`, `localhost`,
  `[::1]`) do not count; a URL assembled from variables without a literal `http(s)://` is not seen.
- Block message: `BLOCKED by lim-outbound (T2): private data was found in web_search: "/…" (line 1), field query.
  Reformulate without home paths, the Hermes settings folder, personal stores or private terms — search by the
  generic name.`

### K8 — the cross-check gate (`limoutbound/crosscheck.py`)

- **Length** = non-whitespace characters of the visible text: correctly closed fenced code blocks and `MEDIA:`
  lines are not counted. Blank lines, indentation and table padding add nothing; a reply wrapped entirely in a
  closed code block is not long. Default threshold: 1500.
- With a fresh (30 minutes) `ok` or `exempt` record of the same session the reply is unchanged. With a `failed`
  record it goes out in full with `> ⚠ Cross-check failed: <reason>`.
- **Without any record** the gate holds the reply: the full text is written to
  `<logs>/held-replies/<YYYYMMDD-HHMMSS>-<first 8 characters of the session id>.md` (mode 0600, folder 0700, a
  second hold in the same second gets `-2`), and the owner receives the start of the reply (at most
  `crosscheck_gate_head_chars`, 700 by default, cut at a paragraph, line or word boundary — never inside a word and
  never inside an open code fence), a blank line, the notice
  `> ⚠ This long reply has not been checked and is not sent in full. …`, a blank line, `MEDIA:<absolute draft path>`
  (the draft arrives as a card) and then the `MEDIA:` lines of the cut-off tail in their original order (cards of a
  report are not lost; the ones already in the head are not duplicated). A `MEDIA:` line inside an indented code
  block or a fence in a list item is moved as text and is not delivered there.
- The draft and the head carry the text **after** secret masking — except when the secret detector itself crashed
  (`event: error`, `step: mask`): then the reply goes out as it was, unmasked (fail-open on T1).
- **Sessions without the gate**: reports of delegated children (`platform="subagent"` in the hook) and Kanban
  workers (`HERMES_SESSION_SOURCE=kanban`; descendants of a child carry `HERMES_DELEGATED_CHILD_CONTEXT`) go to the
  agent, which checks them itself, so the gate leaves them alone — they get the `Cross-check was not performed`
  marker when there is no record. The journal logs `gate: skipped` with the reason `config` | `platform:subagent` |
  `env:delegated_child` | `env:kanban_worker`.
- **What the gate does not do**: it does not check the text — it only refuses to send an unchecked long reply in
  full. Drafts are not cleaned up automatically. The gate trusts the journal, not the fact: a `done` record written
  without a real check opens the gate exactly like a real one.
- **How to release a held reply**: run the cross-check (`scripts/lim-crosscheck done`) and repeat the verified
  text — or, for work progress or a status rather than a result, `scripts/lim-crosscheck exempt --reason "<rule>"`.

### The cross-check journal — `scripts/lim-crosscheck`

A stdlib-only command line that writes the records the gate reads (`<logs>/crosscheck.jsonl`, mode 0600):

| Command | Effect |
|---|---|
| `begin --draft FILE --request FILE\|TEXT [--target answer\|report]` | prints the ready assignment for an independent checker; writes nothing |
| `done --verdict FILE.json [--second-pass] [--session ID \| --no-session]` | a record `kind: crosscheck`, `status: ok` with the non-negative integers `claims_total`, `confirmed`, `refuted`, `unverifiable` (`refuted ≤ claims_total`) |
| `failed --reason TEXT […]` | a record `kind: crosscheck`, `status: failed` |
| `exempt --reason TEXT […]` | a record `kind: exempt` |
| `stats [--days 30]` | counters for the period |
| `check FILE` | runs both detectors over a file before it is sent; exit code 1 when something is found |

The session of a record comes from `--session`, else from the environment variable `HERMES_SESSION_ID` (the Hermes
terminal exports the agent's own session id — the same one the hook receives). With neither, `done` / `failed` /
`exempt` refuse with exit code 2 and write nothing; `begin` refuses too (its assignment always carries the id). A
record without a session is possible only by an explicit `--no-session`: it counts for any session, but for 10
minutes only — a weak "checked somewhere" signal. A delegated child has its own session id; a child checking the
parent's reply passes `--session <parent id>` explicitly (it is printed by `begin`).

Exit codes: 0 success (for `check`: the file is clean), 1 error / invalid verdict / `check` found matches,
2 usage or no session.

The workflow around the journal — who checks, what counts as a claim, how to measure the length — is the skill
[`skills/cross-check/SKILL.md`](skills/cross-check/SKILL.md).

## Parameters

Settings folder: `LIM_HOME` when set, otherwise `lim-outbound` under `HERMES_HOME` (Hermes' own settings root).
Logs go to the sibling `logs` folder of the settings folder — by default `<HERMES_HOME>/logs`.

| File | Content |
|---|---|
| `config.json` | the rule switches and sizes of the table above; `false` switches off only that rule. A missing or broken file leaves **every rule on**; wrong-typed values fall back to the defaults. See [`examples/config.example.json`](examples/config.example.json). |
| `allow.txt` | exceptions of the secret detector: one entry per line — the whole value, or a regular expression the value must match; `#` starts a comment. See [`examples/allow.example.txt`](examples/allow.example.txt). |
| `private-terms.txt` | additional T2 terms, one per line, case-insensitive. See [`examples/private-terms.example.txt`](examples/private-terms.example.txt). |

Journals (JSON lines, mode 0600; values of secrets are never written):

- `<logs>/lim-outbound.log` — `mask` (type, line, position), `block` (tool, rule), `crosscheck` (length, record
  presence, its id and session; `gate: skipped` with the reason, or `gate: failed` when the draft was not written;
  for a held reply `status: held` and `held_file`), `error` (place, tool, exception class — no text).
- `<logs>/crosscheck.jsonl` — the records of the script: `id`, `ts`, `kind`, `status`, `session_id`, `verdict` or `reason`.
- `<logs>/held-replies/` — the drafts of held replies. They carry the full text of the reply after masking (raw
  when the detector crashed). Delete them yourself.

Environment: `HERMES_HOME` (settings root), `LIM_HOME` (the settings folder itself; the name is kept for
compatibility), `HERMES_SESSION_ID` (the script), `HERMES_DELEGATED_CHILD_CONTEXT` and `HERMES_SESSION_SOURCE`
(read by the gate to recognise children and workers), `HERMES_MEDIA_DELIVERY_STRICT` (Hermes' own switch; see
limitations).

## Installation

The repository is the plugin folder: `plugin.yaml`, the package `limoutbound/`, `tests/`, `scripts/` and `skills/`
at its root.

```bash
hermes plugins install 0x0041/lim-outbound          # add --no-enable to install without enabling
hermes plugins list
hermes plugins enable lim-outbound                   # only after --no-enable
hermes plugins validate "$HERMES_HOME/plugins/lim-outbound"
```

Two pieces are not wired by the manifest:

- **The journal script.** It lives at `scripts/lim-crosscheck` inside the plugin folder and imports the package
  next to it; put that `scripts` folder on `PATH` or call the script by its path. It needs Python 3 only.
- **The skill.** The repository ships one, `skills/cross-check/`. The plugin registers hooks only, and Hermes does
  not pick up a `skills/` folder of a plugin that has a `plugin.yaml`, so copy it into the skills directory, and
  again after a plugin update:

  ```bash
  mkdir -p "$HERMES_HOME/skills/productivity"
  cp -R "$HERMES_HOME/plugins/lim-outbound/skills/cross-check" "$HERMES_HOME/skills/productivity/"
  ```

Switch the plugin on and off with `hermes plugins enable lim-outbound` / `hermes plugins disable lim-outbound`.

## Failure behaviour (fail-open)

An internal error in the checks must not block the assistant. Both hooks catch an exception of their own code,
write `event: error` to the journal and let the call through:

- `pre_tool_call` returns `None` — the tool runs unchecked. A block that an earlier, healthy check already produced
  (T2) survives a later crash (T1).
- `transform_llm_output` returns the reply without masking or marking when the detector or the lookup crashed.
- The K8 gate is the only place where a failure changes the text rather than removing a check: when the draft cannot
  be written or the gate logic itself fails, the reply goes out in full with the old marker
  `> ⚠ Cross-check was not performed.` (`error` with `step: held` or `step: gate` in the journal). A reply is never lost.
- The rules are hard only while the code is healthy. A timeout or an exception raised *out of* the hook is Hermes'
  own territory: Hermes fails closed on a hook that raises or takes too long (`hermes_cli/plugins_dispatch.py`,
  fail-closed for policy hooks) — a timeout stays a block.

## Tests

From the plugin folder (no dependencies beyond the standard library; `-B` keeps the tree free of bytecode caches):

```bash
python3 -B -m unittest discover -s tests
```

`tests/samples.py` assembles its fake credentials from pieces at import time, and `tests/test_selfcheck.py` fails
when any file under the plugin contains a literal that the secret detector or the private-term detector recognises
— enabling the plugin would otherwise block later edits of these very files (`write_file` and `patch` go through T1).

## Known limitations

Verified only by attack tests with invented samples — everything below really passes.

**T1 — what the detector does not see** (in the reply and on write):
- a secret assembled at run time (`'sk-' + 'a' * 20`, base64, URL-encoding of the whole string, concatenation
  through variables): the detector reads the text, not the result;
- a value split by a line break or spaces (groups of 4 characters), or with an invisible (zero-width) character
  inside: no match — for a long key only the part before the invisible character is masked (when it has ≥ 16
  characters), the tail stays in the reply;
- URL-encoded separators (`sk%2D…`, `1234567890%3A…`, `%2E` inside a JWT), a changed case of the prefix
  (`SK-`, `GHP_`, `XAI-`), reversed text;
- a secret in `patch.old_string` and `operations[].old_string` (on purpose: removing a secret from a file must not
  be blocked), in `write_file.path`, in the arguments of tools that write text but are not in the table (notes,
  messages, `mcp__*`);
- medium confidence: a value in brackets (`password=(…)` counts as code), in a table (`| token | value |`),
  shorter than 8 characters. A DSN template whose password position holds a placeholder word is caught as a real
  key (high confidence) — close it with a line in the allow file.

**T2 — what passes by:** URL-encoded paths (`%2FUsers%2F…`, `~%2F…`, `Obsidian%20Vault`), backslashes
(`\\Users\\name`; a forward-slash home path is blocked), lowercase variants (`/users/name`, `obsidian vault`, the
settings folder in another case), the dot-lim folder without its slash, `/home/<name>`, a bare user name
(`name/…`), `Documents/Obsidian` without the word Vault, a path assembled in code (`os.path.expanduser('~')`).
User names and project names are covered by lines in `private-terms.txt`.

**K8:** only the text between a correctly closed fence pair is invisible — an unclosed ``` ``` ``` or `~~~` (or a
closing fence with a tail, ``` ``` end```) hides nothing: it and everything after it is visible and counted. The
status of a record is compared strictly (`"OK"` ≠ `ok` → the marker `Cross-check failed: no reason given`); when
Hermes passes no `session_id`, any fresh record counts; of two records with the same second the later line is the
newer one. The head of a held reply is never cut inside an open fence — the cut moves to the fence (when the reply
opens with a fence, the head is empty and the reply opens with the notice). The child marker is a process
environment variable: a gate restarted from inside a child process inherits it and is skipped for every session —
visible as `gate: skipped reason=env:delegated_child` in the journal. Restarting the gate is the owner's action.

**Allow file:** a too-wide regular expression (for example a single dot) switches the detector off entirely — check
the file with `scripts/lim-crosscheck check` after every change.

**Hermes:** the final text is changed by `transform_llm_output`; `post_llm_call` is an observer whose return value
Hermes discards. When another plugin also returns a string from `transform_llm_output`, the first non-empty string
in registration order applies and the hooks after it are not called at all: such a plugin registered earlier leaves
the reply without masks and without the gate — check the plugin list of the profile. Internal tools invoked through
`tool_call` get `pre_tool_call` with their own name (`tools/calls.py`), so the plugin sees them — but scans only the
fields of the table. Masking runs in the turn finalizer on the final response before it is stored; the untransformed
text stays inside the agent as `pre_transform_response`.

**Intersection with Hermes' built-in masking:** Hermes Agent ships its own secret redaction
(`security.redact_secrets`, on by default; the environment switch is `HERMES_REDACT_SECRETS`) for tool output, logs
and chat responses. This plugin neither calls it (`ctx.redact_text()`) nor shares its pattern set; it runs its own
detector on the reply inside `transform_llm_output`. The two work independently; which of them sees a given value
first in a live session was not measured here.

**No measurements of its own:** the plugin has no recall, precision or false-positive numbers — neither against
real traffic nor against the built-in redaction. The only evidence is the unit tests' invented samples and the
attack list above; the skill `cross-check` recommends a planted-error probe before first use.

## Licence

MIT — see [LICENSE](LICENSE).
