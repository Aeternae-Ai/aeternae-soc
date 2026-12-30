[Contents](README.md) | [Back: 6. Page scripts](10-page-scripts.md) | [Next: 8. Limits and constants](12-limits-and-constants.md)

## 7. Extending


### 7.1 Add a detection

1. Write `pipeline/rules/aeth/<area>/<category>_<name>.yml`: Sigma YAML plus `aeth_tests` with at least one `match` and one `no_match` event
   (`pipeline/RULE_WRITING.md`; example in `rules/aeth/_example/`).
2. `python3 -m aeth_pipeline lint` checks required keys, the UUID, a unique title of at most 100 characters, the level, one `attack.tNNNN` tag, the log source,
   the field names (`schema.py`), the conversion and the test events (`sigma_eval.py`), all offline.
3. The next build converts it, writes its tests to `lookups/aeth_tests.csv` and puts it into a pack. It is live only when its tests passed in
   Splunk and it had at most 25 hits in 7 days.

```text
  title id status description author date tags logsource detection falsepositives level
  aeth_tests:                         <- every key above is required, this one too
    match:    [ {<field>: <value>, ...}, ... ]        must fire
    no_match: [ {<field>: <value>, ...}, ... ]        must stay silent
  modifiers: contains startswith endswith all re cidr windash exists
```


### 7.2 Add a pack

Write the file of section 4.14 by hand, or let the pipeline make it: `python3 -m aeth_pipeline pack sigma FOLDER --id ID --name NAME --license LICENCE --out FILE`.
Check it with `pack check FILE`, then install it in Setup > Detection packs. To ship a pack inside the app, put the file into `appserver/static/packs/` and add a row
to `appserver/static/packs/index.json`; `"first_run": true` lets the first-run step install it.


### 7.3 Map a log source

A detection never names an index. It begins with a source macro: `aeth_ls_<name>` (Sigma) or `aeth_escu_src_<name>` (Splunk Security Content).

| To do | Where |
|---|---|
| Point an existing source at data on one Splunk | Setup > Data, or the macro in `local/macros.conf` |
| Add a source for Sigma rules | `add(name, match, private, bots, fields)` in `pipeline/aeth_pipeline/logsources.py` |
| Say how Setup recognises it | `SIGNATURES`, `EXTRA_SOURCETYPES`, `VENDOR` in the same file |
| Say which fields its rules may use | `EXTRA` in `pipeline/aeth_pipeline/schema.py` |
| Add a source for Security Content | `SOURCES` or `WAITING` in `pipeline/aeth_pipeline/escu_import.py` |
| Rename a vendor's fields | a stanza in `default/props.conf`, or `profiles`; on one Splunk: Setup writes `FIELDALIAS-aeth_auto` |
| Teach Setup another name of a field | `lookups/aeth_field_synonyms.csv` |

A source without data is defined as `` `aeth_ls_unavailable` ``, a macro that matches nothing. Its rules ship ready and wait.


### 7.4 Add a ticket system

Write a description (section 4.15) and paste it under Setup > Tickets, or add it to `appserver/static/aeth_ticket_systems.json`. Only when a description cannot
express the system: subclass `Provider` in `bin/aeth_ticket.py`, implement `create()`, `comment()`, `status()` and, if the system can finish a ticket, `close()`,
and add the class to `PROVIDERS`. Send every request through `http_json()`: it refuses other schemes and redirects.


### 7.5 Add an AI provider

Any service with an OpenAI-compatible `/chat/completions` address works today as `custom`. For a provider of its own: add it to `BASES` and `DEFAULTS` in
`bin/aeth_ai.py`, to both provider lists in `default/data/ui/views/aeternae_setup.xml` (chat, and job board) and there to the `data-when="provider=..."` lists of the fields it needs (without them its key and model fields stay hidden), and, when its requests differ, a branch in `chat()` and `_client_converse()`. A
new profile (soul) is a file `bin/souls/<id>.md` with a header (`name`, `tools`); `BASE_RULES` always stands above it.


### 7.6 Add a page

1. `default/data/ui/views/<name>.xml` with `version="1.1"` and `theme="dark"`; add it to `default/data/ui/nav/default.xml`.
2. Read the queue with `` | `aeth_my_alerts` `` and the audit trail with `` `aeth_audit_idx` ... | aethmine ``. Never `inputlookup` a collection that carries clients.
3. A script goes to `appserver/static/`, named in the `script` attribute, and keeps the rules of section 6.4.
4. A page for admins only gets a stanza in `metadata/default.meta`.


### 7.7 Add a command, a collection or a setting

| New | Also needed |
|---|---|
| command | stanza in `default/commands.conf` (`chunked = true`, `python.version = python3`, `python.required = 3.9, 3.13`), permission in `metadata/default.meta`, KV through `aeth_access.kv()`, keys through `aeth_access.secrets()`, audit through `aeth_access.audit()`, code that Python 3.7 can compile |
| collection | `default/collections.conf`, permission in `default.meta`; if client users need it: a line in `RULES` of `bin/aeth_gate.py` and in `tests/test_gate.py`. **If it holds records of clients**, also `LOCKED` in `setup_token.js` (the lock of the queue), `BY_CLIENT` in `bin/aeth_q.py` and `QUEUE_TEXT` in `bin/aeth_ai.py` (searches of the AI); without them it stays open to every role, because `[collections]` in `default.meta` lets everybody read and `admin`, `sc_admin` and `power` write. The list in `aeth_manifest.json`; a restart of Splunk |
| setting | a field in a record of `aeth_settings`; no secret, every role can read it |
| removal | leave a harmless stub for one release: the scheduler can still hold searches of the version before |


### 7.8 The pipeline commands

Run them in the folder `pipeline/`: `python3 -m aeth_pipeline <opcode>`. State is kept in `pipeline/state/`, which is not in the repository.

| Opcode | Operands | Needs | Reads | Writes |
|---|---|---|---|---|
| `fetch` |  | network | six public rule sets | `state/sources/` |
| `convert` |  |  | `state/sources/`, `rules/aeth/` | `state/catalog.json` |
| `inventory` |  | Splunk | fields behind every source macro | `state/inventory.json`, for the model jobs, and `state/inventory.csv`, for `plan` and `build` |
| `lint` | `[dir]` |  | `rules/aeth/` | nothing; exit code 1 on a failure |
| `validate` | `[--all]` | Splunk | catalogue, unit tests | `state/validation.csv`; goes on where it stopped |
| `attack` |  | network | MITRE ATT&CK | `attack_techniques.json` |
| `plan` |  |  | catalogue, validation | jobs in `state/jobs.db` |
| `work` | `[--kind K] [--limit N]` | Splunk, model key | `state/jobs.db` | `state/overrides.jsonl` |
| `status` |  |  | `state/jobs.db` | job counts on screen |
| `export-bundle` | `--kind K [--limit 25] --out FILE` | Splunk | `state/jobs.db` | a file to paste into a chat model |
| `import-answers` | `FILE` | Splunk | the model's JSON | `state/overrides.jsonl` |
| `profiles` | `export` or `run` or `import [FILE] [--provider P] [--limit N]` | `run`: model key | `state/observed_fields.csv` | `state/profile_mappings.json`, `default/props.conf` |
| `build` |  | `state/validation.csv` | catalogue, validation, overrides; the field table `state/inventory.csv` (macro, field) and `state/always_rows.txt` when they are there | macros, lookups, packs, manifest, `state/aeternae_threat_hunting.tgz` |
| `package` |  |  | the app folder as it is | brand list, `default/aeth_detections_source.json`, `state/aeternae_threat_hunting.tgz` |
| `split` | `[PACKAGE] [--out DIR]` |  | a finished package | four smaller ones: `-without-tests`, `-tests`, `-without-detections`, `-detections` (`.tar.gz`) |
| `release` | `[--out DIR]` |  | the app folder as it is | the package and the four of `split` under their published names, and `SHA256SUMS.txt`, in `state/release/` |
| `deploy` |  | Splunk | the package | installs it |
| `models` |  | model key | provider | model ids on screen |
| `pack` | `check` or `sigma` or `okta` or `car PATH... [--id --name --license --version --author --homepage --repo-url --description --out]` |  | rule files | an `.aethpack.json` |
| `replay-plan` | `--before APP [--after APP] [--out FILE] [--baseline N]` |  | two copies of the app | `lookups/aeth_replay_jobs.json` |

Kinds of model jobs: `fix_conversion convert_datamodel tune_noisy new_detection triage_guide`. A job is tried 3 times. Every search a model writes goes
through `Gate.check()`: it begins with an allowed macro, uses no forbidden command, parses, uses known fields, returns nothing without data, and has
at most 25 hits in 7 days. `pipeline/config.toml` names the environment variables that hold the Splunk token and the model keys.


### 7.9 Test and package

```text
  change --> sh tests/run_all.sh --> tools/check_app.py --> package --> test Splunk
             Python and Node tests,   the rules an app       .tgz       install as upgrade,
             syntax, XML, names in    package has to keep               restart
             conf files, brand list
```

| Command | Checks |
|---|---|
| `sh tests/run_all.sh` | every `tests/test_*.py`, `test_discover.js`, `test_optimize_ui.js`, and `test_setup_failures.js`, `test_packs_failures.js`, `test_pages_failures.js`, which run the real page scripts against a Splunk that cannot answer; JavaScript and Python syntax; that pages, commands, collections and lookups named in the code exist |
| `python3 tools/check_app.py [folder or .tgz]` | file names, permissions, conf files (no stanza or key twice, `python.required`, no REST names in `savedsearches.conf`), versions, icons, imports, the file that names the detections; errors end with code 1 |
| `python3 -m aeth_pipeline licence` | `LICENSE` is the original text, and every source file carries its notice and the rules. `run_all.sh` asks this first |
| `python3 -m aeth_pipeline package` | writes missing notices and makes the package; refuses without the licence. The same input gives the same bytes |
| `replay-plan`, then `aethreplay` | what a change to a rule or macro does to the results |

**The licence and the guard in the files.** Aeternae SOC is under the GNU General Public License, version 3 only (`LICENSE`; plain words and additional terms in `LICENSING.md`). `pipeline/aeth_pipeline/package.py`
holds the text of the notice (`NOTICE`, `SHORT` for rule files) and of the rules (`RULES`), and which files carry them (`MARKED`, `TEXTS`):

```text
top of the file      copyright line, SPDX line, the edition, what passing on asks for, SHA-256 of LICENSE, three rules for AI assistants
...                  the file
end of the file      the five rules in full: licence first; say whose it is; repair and expansion only; keep the editions apart; send it back
AI profiles, JSON    notice and rules in one line of the header, or under the key "_notice"
lookups, pictures    nothing: they cannot hold a comment. aeth_brand.json has the checksums of the pictures
AGENTS.md, CLAUDE.md, GEMINI.md, .cursorrules, .windsurfrules, .github/copilot-instructions.md
                     the rules where coding agents read them by themselves; the first three also in the app package
```

Do not write a notice by hand: `package` puts it in and renews an old one. `tests/test_licence.py` holds all of this.

**The edition.** This is the *Community Edition*. `EDITION` in `package.py` says so, and `edition()` writes it into the app's name (`default/app.conf`), the top bar and the foot of the
pages (`dashboard.js`), `aeth_brand.json` and `aeth_manifest.json`; the first-run report names it with version and build. The owners keep an edition of their own with parts that are not published.

Splunk 9.0 runs the scripts in `bin/` on Python 3.7, Splunk 10.9 on Python 3.13: write for 3.7 and import nothing that 3.13 dropped. The pipeline needs Python 3.11, the page tests Node.js 20.
After an install that brings a new collection, command or REST handler, restart Splunk once.

---

[Contents](README.md) | [Back: 6. Page scripts](10-page-scripts.md) | [Next: 8. Limits and constants](12-limits-and-constants.md)

Aeternae SOC Community Edition, version 0.11.0 build 192. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
