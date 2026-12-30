# AETH detection pipeline

Turns open rule sets (SigmaHQ, Splunk Security Content, Hayabusa, mdecrevoisier, LOLRMM, LOLDrivers) and Aeternae's
own rules (`rules/aeth`, see `RULE_WRITING.md`) into validated detections for the AETH Splunk app. Language models can then
fix, convert, tune, extend and document them, if you give it a key for one; that part is optional. See `../AGENTS.md` for the rules
every contributor (human or model) follows.

## What you need it for

* **You changed a page, a script, a setting or a lookup:** `python3 -m aeth_pipeline package` makes the installable package out
  of the app folder as it is. It needs Python and `pip install -r requirements.txt`; no Splunk, no rule sets.
* **You need the package for Splunkbase:** `python3 -m aeth_pipeline split` makes four files out of that package, because virus
  scanners take the text of detections and of their test events for the attacks they describe: the app without the test events,
  the test events alone, the app without tests and detections (what goes to Splunkbase), and the detections alone. Unpacked over
  the installed app, the detections and then the test events bring back the complete app, byte for byte.
* **You publish a release:** `python3 -m aeth_pipeline release` packages, splits and writes the five files under their names, with
  `SHA256SUMS.txt`, into `state/release` (`--out DIR` for another folder). `package` writes the checksum of the detections into the app
  (`default/aeth_detections_source.json`), and Setup installs only the file with that checksum. So publish the files of one run
  together, commit that JSON file with them, and never put another file under a name that is out: a change needs a new build number.
* **You wrote a detection:** `python3 -m aeth_pipeline lint` checks it and runs its test events, offline. Send it in; it is
  validated in a Splunk and packed at the next build. You do not have to build.
* **You want to rebuild all detections yourself:** that is the rest of this page. A build only switches on what was validated
  on *your* Splunk (`state/validation.csv`, written by `validate`). Without that file every detection would be parked as
  `not_validated`, so `build` stops with an error when it is missing or empty: run `validate` first.

## Setup (once; the commands are for Windows)

```
cd pipeline
py -3.11 -m pip install -r requirements.txt
copy config.example.toml config.toml
setx AETH_SPLUNK_TOKEN "<Splunk Web > Settings > Tokens > New Token>"
setx MOONSHOT_API_KEY "<Kimi key>"
setx ZAI_API_KEY "<GLM key>"
```
Open a new terminal so the variables load. The pipeline reads the keys from the environment and writes them nowhere. `setx` itself keeps them in your Windows user settings
(the registry) until you take them out there.

Everything it works out is kept in `state/` (not in the repository).

## Run

| Step | Command | Time |
|---|---|---|
| Get rules | `python -m aeth_pipeline fetch` | 1 min |
| Convert | `python -m aeth_pipeline convert` | 20 s |
| Field inventory | `python -m aeth_pipeline inventory` | 2 min |
| Validate | `python -m aeth_pipeline validate` | ~1 h |
| ATT&CK list | `python -m aeth_pipeline attack` | 1 min |
| Queue model work | `python -m aeth_pipeline plan` | seconds |
| Run models | `python -m aeth_pipeline work` | hours (Ctrl+C safe, resumes) |
| Build + install | `python -m aeth_pipeline build` then `deploy` | 1 min |

`status` shows job counts. `work --kind triage_guide --limit 50` runs a slice. For a chat model that has no API: `export-bundle` / `import-answers`
(`ASTRA_GPT_INSTRUCTIONS.md` is what to tell it first).

No token for port 8089? `tools/browser_validate.js` does the same validation from the Splunk Web console; export with
`| inputlookup aeth_validation | outputlookup aeth_validation_export.csv` and copy that file to `state/validation.csv`.

## Gates

For a detection over logs you collect: parses in Splunk · starts with an `aeth_ls_*`/`aeth_escu_src_*` macro · no index/sourcetype/tstats/map/outputlookup ·
every field was seen behind the macro or is in its documentation · ≤ 25 results in all in your last 7 days · returns nothing when there is no data ·
only uses lookups the app ships · our own rules: their tests pass.

Two kinds cannot be tried on data and ship without being live. A sound rule over logs you do not collect goes into a pack as `ready_when_source_on`: it parses,
returns nothing without data and has its lookups, but its fields and its noise are not checked (one that is not sound stays out: `data_not_collected`). A search on
Splunk's data models, `tstats` included, ships switched off as `ready_when_cim_on`. `decide()` in `aeth_pipeline/build.py` is the whole rule.

## One term is spelled differently in the packs

Splunk's AppInspect refuses a package in which the text `rm -rf` stands, also when it is what a detection looks for. The pack
searches write it as `rm -*rf`, which finds the same and a little more (`rm -vrf`, for one). `SPELLINGS` and `respell()` in
`aeth_pipeline/build.py` do that on every build, never in an exclusion. The catalogue, and with it the Detections page and
the search an alert carries, keeps the rule as its author wrote it. Today this touches one rule, Sigma's "Commands to Clear
or Remove the Syslog - Builtin" (`sigma:e09eb557-96d2-4de9-ba2d-30f712a5afd3`).

## Catalog reasons

`ok` (scheduled) · `ready_when_source_on` (sound, in a pack, waits for Setup to find its data) · `informational` (Sigma level informational: hunting only) · `fields_missing` (a field is not confirmed in any data and is not a documented name) · `tests_failed` · `data_not_collected` ·
`not_read_only` (a command that is not on the list in PACKS.md, also behind a macro; read again at every build) · `noisy_needs_tuning` · `parse_error` · `lookup_missing` · `rows_without_data` · `needs_datamodel` / `no_source` / `failed`
(conversion). Browse them on the Detections dashboard; model jobs pick up the fixable ones.

## Licences

Sigma and Hayabusa rules: Detection Rule License 1.1 (attribution kept in the catalog: author + source URL).
Splunk Security Content, LOLRMM, LOLDrivers: Apache 2.0. mdecrevoisier: CC0 1.0. Aeternae originals: GPL 3.0, like the app. SwiftOnSecurity sysmon-config: CC BY 4.0. splunklib 2.1.1 and deprecation 2.1.0: Apache 2.0. packaging 24.0: Apache 2.0 or BSD.

## Vendor field profiles (models draft, data decides)

`python3 -m aeth_pipeline profiles export|run|import` maps the field names a vendor's data carries to the names the
detections filter on. Input: `state/observed_fields.csv` (sourcetype, field, count), exported from Splunk by sampling
each sourcetype in the test indexes (`... | head 3000 | spath | fieldsummary | outputlookup append=true
aeth_observed_fields.csv`, then copy the lookup to `state/`). `export` writes the jobs and a bundle to paste into
a chat model; `run` asks a configured API model; `import` takes the JSON answer. Every answer is checked:
a mapping is kept only if its source field was really observed and its target is a field the rules need. Accepted
mappings are written to `default/props.conf` as `FIELDALIAS-aeth_profile` (ASNEW): into the sourcetype's own stanza when the
file has one, otherwise into the generated block, so that no stanza stands twice. After a build and install, the
Fields column in Setup shows whether coverage went up; a mapping that does not raise it should be removed from
`state/profile_mappings.json`. Names alone do not fix values in another format: check a few rules against the data.
