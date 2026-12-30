[Contents](README.md) | [Back: Page scripts](29-page-scripts.md) | [Next: Tools and Sysmon scripts](31-tools-and-sysmon-scripts.md)

## Detection pipeline

Python that turns upstream rules into the packaged app. 267 entries in 20 files.


### pipeline/aeth_pipeline/__main__.py

*Command line of the detection pipeline: fetch, convert, validate, build, package, split, release, pack and related commands.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 76 | `config` | function | `config()` | Reads `config.toml` of the pipeline folder and returns it. Ends the program with a hint when the file is missing or Python is older than 3.11. |
| 92 | `source_dir` | function | `source_dir(name)` | Returns the folder of one downloaded rule source under `state/sources`: the single folder inside the archive when there is one. |
| 98 | `cmd_fetch` | function | `cmd_fetch(a)` | Downloads the six rule repositories as zip files from GitHub and unpacks them into `state/sources`, replacing the old copies. |
| 108 | `cmd_convert` | function | `cmd_convert(a)` | Converts the Sigma, ESCU, extra and own rules to Splunk searches, drops duplicates and writes them all to `state/catalog.json`. |
| 125 | `load_catalog` | function | `load_catalog()` | Reads `state/catalog.json`. Returns the rules and the set of ESCU macros they use. |
| 132 | `splunk_and_gate` | function | `splunk_and_gate(cfg)` | Opens the Splunk connection and builds the checker for model answers from the saved field inventory. Returns both and the path of the inventory file. |
| 141 | `save_inventory` | function | `save_inventory(inventory, inv_path)` | Writes the fields seen behind every macro to `inventory.json` and `state/inventory.csv`. In the CSV, macros that were not asked this time keep their old rows. |
| 154 | `cmd_inventory` | function | `cmd_inventory(a)` | Asks Splunk which fields exist behind every log source macro and its BOTS twin, and writes them to `state/inventory.json` and `state/inventory.csv`. |
| 165 | `cmd_validate` | function | `cmd_validate(a)` | Checks every converted rule in Splunk with several threads: syntax, rows without data, local and BOTS hits, unit test. Writes `state/validation.csv` and skips rules already done unless --all is given. |
| 182 | `cmd_validate.save` | function | `save()` | Writes all results so far to `state/validation.csv`, so a stopped run can go on later. |
| 186 | `cmd_validate.one` | function | `one(r)` | Checks one rule in Splunk and stores its result row: parse and whether it only reads, empty rows, hits in 7 days, hits in BOTS and its unit test, which is read first as well. Saves the file after every 100 rules. |
| 229 | `cmd_plan` | function | `cmd_plan(a)` | Queues model jobs from the catalog and the validation results, with the Windows ATT&CK techniques that no live rule covers yet. |
| 247 | `providers_from` | function | `providers_from(cfg)` | Returns a `Provider` for every model provider in the config that is not switched off, keyed by name. |
| 251 | `cmd_work` | function | `cmd_work(a)` | Runs queued model jobs with the configured providers until they are done or the limit is reached. Afterwards saves the field inventory as JSON and CSV and puts interrupted jobs back in the queue. |
| 263 | `cmd_status` | function | `cmd_status(a)` | Prints how many model jobs there are for each kind and state. |
| 268 | `cmd_export` | function | `cmd_export(a)` | Writes a bundle of queued tasks to a file, to be answered by hand in ChatGPT, and prints how many it holds. |
| 273 | `cmd_import` | function | `cmd_import(a)` | Reads a file of answers, checks each one in Splunk and prints how many were accepted. |
| 278 | `cmd_build` | function | `cmd_build(a)` | Writes all generated parts of the app (macros, lookups, catalog, tests, packs, manifest) from the catalog and validation results, then packages it. Ends with an error when there are no validation results. |
| 309 | `notices` | function | `notices()` | Writes the licence notice into every file that has to carry it and stops the command if the licence or a notice is still wrong. |
| 317 | `cmd_licence` | function | `cmd_licence(a)` | The `licence` command: says whether the original GPL text is there and how many files carry its notice, or stops with a list of what is wrong. |
| 324 | `cmd_package` | function | `cmd_package(a)` | Refreshes the brand hashes and the source archive the app offers for download, then packs the app as it is, without rebuilding the detections. |
| 330 | `cmd_split` | function | `cmd_split(a)` | Cuts a finished package into four more: the app without the unit tests, the tests alone, the app without tests and detections, and the detections alone. Prints name and SHA-256 of each file, the source package included. |
| 344 | `cmd_release` | function | `cmd_release(a)` | Runs `package` and then `release`: writes the five files of a release and `SHA256SUMS.txt` into a folder and prints their checksums. |
| 353 | `cmd_deploy` | function | `cmd_deploy(a)` | Copies the built package to a folder that Splunk can read (the one named in the configuration, or C:\Users\Public\splunk-readable) and asks Splunk to install it. |
| 363 | `cmd_profiles` | function | `cmd_profiles(a)` | Exports jobs for mapping vendor fields, or sends them to a model, or imports answers. Accepted mappings go to `state/profile_mappings.json` and the app's `props.conf`. |
| 405 | `cmd_models` | function | `cmd_models(a)` | Prints the model names each configured provider offers, or the error it gave. |
| 413 | `cmd_attack` | function | `cmd_attack(a)` | Downloads MITRE ATT&CK Enterprise and writes the current Windows techniques to `attack_techniques.json`. |
| 431 | `main` | function | `main()` | Reads the command line, creates the state folder and runs the chosen pipeline command. `pack`, `profiles`, `replay-plan` and `lint` load their module only when used. |


### pipeline/aeth_pipeline/build.py

*Writes the app's generated parts: detection catalogue, macros, detection pack searches and lookups.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 36 | `lookups_for` | function | `lookups_for(spl, depth=0)` | Returns the names of the lookups a search uses, including those inside the macros it calls, up to five levels deep. |
| 54 | `replace_block` | function | `replace_block(path, part, text)` | Replaces the text between the generated-part markers in a conf file, or adds the block at the end when it is not there. Hand-written stanzas stay untouched. |
| 69 | `read_inventory` | function | `read_inventory(path)` | Loads `state/inventory.csv` into `INVENTORY`: for each source macro the fields seen in data, with the local and BOTS variants merged. |
| 79 | `read_tests` | function | `read_tests(path)` | Loads the unit test results from the validation file into `TESTS`, by rule id. |
| 88 | `known_fields` | function | `known_fields(macro)` | Returns the fields a rule over this macro may rely on: seen in data, documented by the vendor or created by the app's own field layer. |
| 103 | `missing_fields` | function | `missing_fields(row)` | Returns the fields a rule uses that are not known for its source macro. |
| 109 | `decide` | function | `decide(row, val)` | Decides whether a rule goes live. Returns the flag `1` or `0` and the reason, such as `ok`, `not_read_only`, `parse_error`, `noisy_needs_tuning` or `ready_when_source_on`. |
| 170 | `write_catalog` | function | `write_catalog(rows, validation, app_dir)` | Writes `lookups/aeth_detections.csv`, one row per rule with its state, reason, check results and shortened texts. Returns the path. |
| 190 | `prepare_lookups` | function | `prepare_lookups(rows, app_dir, escu_root)` | Reads the app's macros, copies the Security Content lookups the converted rules need into the app and writes their stanzas. Returns the names shipped and the names still missing. |
| 220 | `write_sources` | function | `write_sources(rows, validation, app_dir)` | Writes `lookups/aeth_sources.csv`: for each log source macro its definition, vendor, rule counts and the search text Setup uses to find that data. |
| 261 | `write_tests` | function | `write_tests(rows, rules_dir, app_dir)` | Turns the unit tests of the original rules into searches over made-up events and writes them to `lookups/aeth_tests.csv`. Returns how many rules have one. |
| 308 | `write_macros` | function | `write_macros(app_dir, escu_root, escu_used)` | Writes the generated macros of the log sources and of ESCU into the app's `macros.conf`. |
| 326 | `not_streaming` | function | `not_streaming(spl, macros=None)` | Returns why a search cannot be a `multisearch` branch, such as the first unsuitable command, or an empty string when it can. |
| 349 | `is_streaming` | function | `is_streaming(spl, macros=None)` | Returns True when every top-level command of a search may stand in a `multisearch` branch. |
| 366 | `respell` | function | `respell(spl)` | Writes certain literals of a search, listed in `SPELLINGS`, with a wildcard instead, in quoted text of the `search` command only. Leaves excluded terms, other commands, macro calls and comments alone, so that the search finds no less. |
| 404 | `rule_search` | function | `rule_search(r)` | Prepares one rule for a pack: respells its search, carries the client along, and returns the search, the rewriter's status, and `events` or `summary` as its kind. |
| 412 | `pack_search` | function | `pack_search(rules, skipped=None, ready=None)` | Builds the one search that runs a pack of rules: `multisearch` for event rules, `union` for the others, then the tail that adds rule name, severity and client. Refuses a rule id with other characters than letters, digits and `_ . : -`. Notes rules that could not carry a client in `skipped`. |
| 436 | `write_tenancy_skipped` | function | `write_tenancy_skipped(skipped, rows, state_dir)` | Writes `state/tenancy_skipped.csv`, the packed rules whose rows could not be given a client, with the reason. Returns the path. |
| 451 | `write_packs` | function | `write_packs(rows, validation, app_dir, state_dir=None)` | Groups the live and waiting rules by source into packs of 20 and writes them as hourly saved searches. Also writes `lookups/aeth_unsplittable.csv` and returns the numbers of packs and of live rules. |
| 522 | `safe_rex` | function | `safe_rex(spl)` | Rewrites a regex that looks for the same character four or more times into a form that cannot stall Splunk's regex engine. Returns the new search text. |
| 528 | `safe_rex.one` | function | `one(m)` | Builds the replacement for one such pattern: n times "anything but the character, then the character" on one line. |
| 536 | `dedupe` | function | `dedupe(rows)` | Drops rules that repeat an earlier one by upstream id or by search text, in the order of preference of the sources. Returns the rest and the number dropped. |
| 552 | `read_always_rows` | function | `read_always_rows(path)` | Loads into `ALWAYS_ROWS` the ids of rules that return a row even without data. These rules are never scheduled. |
| 559 | `read_validation` | function | `read_validation(path)` | Reads the validation results into a dict by rule id. Returns an empty dict when the file is missing. |
| 566 | `apply_overrides` | function | `apply_overrides(rows, validation, path)` | Merges accepted model answers from `state/overrides.jsonl` into the rules: triage guides, new searches and new detections. Returns the rules and the validation results. |
| 612 | `write_source_fields` | function | `write_source_fields(rows, validation, app_dir)` | Writes `lookups/aeth_source_fields.csv`: for each source, the fields its shipped rules filter on and how many rules use each. Returns the number of pairs. |
| 632 | `write_known_data` | function | `write_known_data(app_dir, security_content)` | Writes `lookups/aeth_known_data.csv` from Security Content's data source files: per source type the add-on and field names. Setup uses it to recognise unknown data; returns the row count. |
| 663 | `write_brand` | function | `write_brand(app_dir)` | Writes `default/aeth_brand.json` with the SHA-256 of every logo and brand file in the app, but only when the content changed, because the newest file gives a package its time. Returns the hashes. |
| 682 | `write_manifest` | function | `write_manifest(app_dir, detections, live, pack_searches)` | Writes `aeth_manifest.json` with version, build, detection counts, pack count, collections, the Splunk version this build was run on (`tested`) and the one the builds up to 180 were run on (`tested_before`). Setup compares an install with it. |


### pipeline/aeth_pipeline/escu_import.py

*Imports Splunk Security Content detections and renames their macros to aeth_escu names.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 159 | `severity` | function | `severity(doc)` | Returns the severity of an ESCU detection: critical for a score of 70 or more, otherwise by its type. |
| 174 | `load_macros` | function | `load_macros(root)` | Reads all macro files of Security Content. Returns a dict from macro name, with its argument count, to definition and arguments. |
| 185 | `rename_macros` | function | `rename_macros(spl)` | Gives every macro in a search the app's own prefix: `aeth_escu_src_` for a data source, `aeth_escu_` for the rest. |
| 186 | `rename_macros.sub` | function | `sub(m)` | Returns the renamed form of one macro call, with its arguments kept. |
| 196 | `rename_macros_cim` | function | `rename_macros_cim(spl)` | Renames ESCU's macros to `aeth_cimx_` names in a search that stays on its data model. Macros of Splunk's CIM add-on keep their names. |
| 201 | `rename_macros_cim.sub` | function | `sub(m)` | Returns one macro call with the source prefix, the `aeth_cimx_` prefix or unchanged, depending on whose macro it is. |
| 212 | `convert_all` | function | `convert_all(root)` | Reads every Security Content detection that is not deprecated into a catalog row. Returns the rows, marked converted, needs_datamodel or no_source, and the set of macros they use. |
| 246 | `macros_conf` | function | `macros_conf(root, used)` | Returns the text of all `aeth_escu_` and `aeth_cimx_` macros: sources mapped to this app, utility macros from ESCU with those they call, and filters that let everything through. |
| 310 | `referenced_lookups` | function | `referenced_lookups(spl)` | Returns the lookup names that follow `lookup` or `inputlookup` in a search. |
| 314 | `lookup_defs` | function | `lookup_defs(root)` | Reads the CSV lookups of Security Content. Returns for each name its file path and the text of its `transforms.conf` stanza. |
| 363 | `_split_pipes` | function | `_split_pipes(spl)` | Splits a search at its top-level pipes, not those inside quotes, brackets or macros. Returns the trimmed parts. |
| 387 | `_mask` | function | `_mask(text)` | Returns a copy of the same length with quoted strings blanked out, so a search for keywords does not hit values. |
| 392 | `dm_to_raw` | function | `dm_to_raw(spl)` | Rewrites a search with one `tstats` over a supported data model into a search over raw events. Returns search, macro and fields, or None and the reason it cannot. |
| 443 | `convert_datamodel_rows` | function | `convert_datamodel_rows(rows, used)` | Rewrites in place the rows that need a data model where `dm_to_raw` can, and marks the rest to run on Splunk's CIM add-on. Returns how many were rewritten. |


### pipeline/aeth_pipeline/lint.py

*Checks and unit-tests the original rules before they are converted.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 30 | `sigma_level_fields` | function | `sigma_level_fields(det)` | Returns the field names used in a rule's detection block. Raises ValueError for keywords without a field or a modifier that is not allowed. |
| 46 | `check_file` | function | `check_file(path, seen)` | Checks one original rule file: required keys, unique id and title, level, ATT&CK tag, log source, fields, conversion and its unit tests. Returns the list of problems. |
| 108 | `run` | function | `run(root)` | Checks every rule file under a folder, prints the failures and a total, and returns how many files failed. |


### pipeline/aeth_pipeline/llm.py

*Chat client for the optional model providers; keys come from environment variables.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 27 | `_NoRedirect` | class | `_NoRedirect(urllib.request.HTTPRedirectHandler)` | A URL handler that follows no redirect, so a request that carries an API key stays with the configured provider. |
| 29 | `_NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None, which makes a redirect answer end as an HTTP error. |
| 36 | `_open` | function | `_open(req, timeout)` | Opens a request without redirects and without a proxy from the environment. Raises `ProviderError` unless the address is https, or http on this machine. |
| 43 | `ProviderError` | class | `ProviderError(RuntimeError)` | Error raised when a model provider is set up wrongly, refuses a request or does not answer. |
| 47 | `Provider` | class | `Provider(object)` | One model provider with an OpenAI-compatible API: its address, model, key variable, limits and time of the last request. |
| 48 | `Provider.__init__` | method | `__init__(self, name, cfg)` | Takes name and settings of a provider from the config, with defaults for temperature, answer length and requests per minute. |
| 59 | `Provider.key` | method | `key(self)` | Returns the API key from the environment variable named in the config. Raises `ProviderError` when it is not set. |
| 65 | `Provider._post` | method | `_post(self, path, body)` | Sends a JSON body to a path of the provider with the key in the header, and returns the parsed answer. |
| 71 | `Provider.models` | method | `models(self)` | Asks the provider for its list of models and returns their names. |
| 76 | `Provider.chat` | method | `chat(self, system, user, retries=4)` | Sends a system and a user message and returns the answer text and token usage. Keeps to the requests per minute, tries again on 429, server errors and lost connections, then raises `ProviderError`. |
| 100 | `extract_json` | function | `extract_json(text)` | Finds and returns the first complete JSON object in a model's answer, whatever text surrounds it, also with quotes inside its values. Raises ValueError when there is none. |


### pipeline/aeth_pipeline/logsources.py

*Table of log source macros and field renames that lets converted detections run in any environment.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 28 | `wel` | function | `wel(channel, bots=None)` | Returns the two search texts for a Windows event channel: the source type a forwarder uses here, and its lower-case twin in the BOTS v3 sample data. |
| 79 | `sysmon` | function | `sysmon(codes)` | Returns the two search texts, for this Splunk and for BOTS, that select the given Sysmon event codes. Adds a word every such event holds, so Splunk reads less of the index. |
| 91 | `add` | function | `add(name, match, private, bots, fields=None)` | Registers one log source in `LOGSOURCES` with its Sigma match keys, its two search texts and its field renames. |
| 290 | `vendor` | function | `vendor(name)` | Returns the vendor name for a log source from the `VENDOR` list, or "Other" when none fits. |
| 294 | `resolve` | function | `resolve(logsource)` | Returns the name of the most specific log source whose match keys all equal those of the rule, or None when there is none. |
| 304 | `macros_conf` | function | `macros_conf(variant='private')` | Returns the text of the `aeth_ls_` macros and their BOTS twins, with the placeholder macro for sources that are not collected. |


### pipeline/aeth_pipeline/package.py

*Makes the installable .tgz of the app with notices and licences, reproducibly, names the file of detections that belongs to it, and cuts out the smaller packages of a release.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 104 | `to_mark` | function | `to_mark(root=ROOT)` | Lists every file that has to carry a licence notice, with the lines of its notice: the short one for the detection rules of our own and the AI profiles, the full one for everything else. |
| 113 | `dress` | function | `dress(rel, lines)` | Turns the lines of a notice into a comment of the kind the file takes: `#`, `/* */`, `<!-- -->`, a quoted block in Markdown, a key in JSON. |
| 123 | `whole` | function | `whole(lines)` | Joins a notice and its rules into one line, for JSON files and AI profile headers. |
| 128 | `rules_for` | function | `rules_for(lines)` | Returns the full rules that belong to a notice. There is one set: those of the Community Edition. |
| 133 | `whole_text` | function | `whole_text(lines)` | Returns the notice and its rules as the lines that go to the end of a Markdown file. |
| 138 | `with_notice` | function | `with_notice(rel, text, lines)` | Returns the text of a file with the current notice at its top and the full rules at its end, in place of older ones. |
| 167 | `edition` | function | `edition(root=ROOT, write=True)` | Writes the edition into the app's name, its page script and its two lists, and returns the files that said something else. With `write=False` it only looks. |
| 182 | `stamp` | function | `stamp(root=ROOT)` | Writes the edition into the app and the notice into every file on the list. Returns the names of the files that changed. |
| 195 | `guard` | function | `guard(root=ROOT)` | Checks that `LICENSE` is the original text and that every file on the list carries its notice. Returns an empty list or one sentence for each fault. |
| 212 | `wanted` | function | `wanted(rel)` | Tells whether a file of the app folder belongs in the package. Keeps out local settings, caches, hidden and backup files, and files the app writes itself. |
| 219 | `mode_of` | function | `mode_of(rel)` | Returns the file permissions inside the package: executable for Python scripts directly in `bin/`, plain for everything else. |
| 224 | `tree` | function | `tree(folder, keep=lambda rel: True)` | Returns every file under a folder that the `keep` test lets through, as relative path to absolute path. |
| 236 | `newest` | function | `newest(files)` | Returns the latest change time among the files on disk, in whole seconds. The file that names the detections does not count, because it is written from what this time goes into. |
| 241 | `tar_bytes` | function | `tar_bytes(files, top, mode=lambda rel: 420, when=None, folders=True)` | Returns the bytes of a .tar.gz with sorted names, given modes and one time for all files, so that the same input always gives the same bytes. |
| 260 | `write_tar` | function | `write_tar(files, out, top, mode=lambda rel: 420, when=None, folders=True)` | Writes the archive of `tar_bytes` into a file and returns its path. |
| 267 | `app_files` | function | `app_files(app_dir, root=ROOT)` | Collects what goes into the app package: the wanted app files, the notices, the licence and the third-party licence texts. |
| 279 | `write_app` | function | `write_app(app_dir, out, root=ROOT, when=None)` | Writes the installable app package, with the file that names its detections, and returns its path. Ends the program when a notice or the licence texts are missing. |
| 316 | `release_name` | function | `release_name(app_conf)` | Reads version and build out of the text of `default/app.conf` and returns them with the name that the files of a release begin with. Ends the program when one is missing. |
| 323 | `first_line` | function | `first_line(data)` | Returns the first line of a file's bytes with its line break: the column names of a CSV. A file that is one line without a line break is returned whole; up to build 185 it came out empty. |
| 330 | `is_detections` | function | `is_detections(name)` | Tells whether a file of the package belongs to the detections: the catalogue, the searches, the manifest, the shelf of packs and the ESCU lookups. |
| 335 | `detections_tar` | function | `detections_tar(files, when)` | Returns the bytes of the package with the detections alone and the number of files in it, licences and notice included. Both `package` and `split` use it, so that the checksum and the file cannot differ. |
| 342 | `write_source` | function | `write_source(app_dir, files, when)` | Writes `default/aeth_detections_source.json`: name, size, SHA-256 and address of the one file of detections that belongs to this build. Returns its path. |
| 353 | `without_detections` | function | `without_detections(files)` | Returns the files of an app without its detections: lookups with their column names only, no pack searches, an empty shelf, and a manifest with zero counts and the place where the detections are. |
| 371 | `split` | function | `split(src, without, tests, bare=None, detections=None)` | Writes the smaller packages out of a whole one: without tests, tests alone and, when asked for, without detections and detections alone. Ends the program before writing when the package lacks the licence or a needed file. Returns each file's SHA-256. |
| 399 | `release` | function | `release(src, folder)` | Writes the five files of a release under their published names, with `SHA256SUMS.txt`. Ends the program when the detections are not the file that the package names, because Setup would refuse them. |


### pipeline/aeth_pipeline/packs.py

*Checks detection pack files and converts Sigma, Okta and other rule folders into packs.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 48 | `balanced` | function | `balanced(q)` | Returns True when the square brackets and double quotes of a search are paired. |
| 67 | `outside` | function | `outside(q)` | Returns a search at its full length with only the search language left in it: what stands in double quotes or behind a backslash is a quotation mark; a comment and any character that ASCII does not print is blank. |
| 87 | `strange` | function | `strange(q)` | Finds the words of a search that stand where a command stands and are not on the list `READS`, read as Splunk reads: a pipe or bracket inside double quotes or behind a backslash is text, a comment is nothing, an apostrophe holds nothing. Names `dnslookup` too. |
| 94 | `as_text` | function | `as_text(answer)` | Puts the list of commands from Splunk's parser together to one search again. |
| 100 | `parsed_problem` | function | `parsed_problem(answer, allow=())` | Reads the answer of Splunk's parser and returns what in a search does more than read, or an empty string. `allow` names commands that stand in the text itself and are accepted. |
| 113 | `mapped` | function | `mapped(q)` | Takes the searches that `map` runs out of their quotes. A map that names a saved search, a subsearch or two searches gives none, and neither does one that only stands in a text. |
| 124 | `tables` | function | `tables(q, command)` | Lists the lookup tables that `inputlookup` or `outputlookup` name in a search. Gives None for a name in quotes, a missing one, or one with other characters than letters, digits and `_ . -`. |
| 136 | `baseline` | function | `baseline(q)` | Says which of `map` and `outputlookup` the validator and the build accept in a search: `map` when the search it runs stands there, `outputlookup` into a list that the same search reads and that is not one of this app. What stands in quotes does not count. Splunk's own library has a few such searches. |
| 149 | `written_out` | function | `written_out(q, macros, depth=0)` | Puts the definition of every macro in its place in a search, inside quotes too, with its arguments. A macro it does not know stays as it is. |
| 151 | `written_out.put` | function | `put(m)` | Returns the definition of one macro call with its arguments filled in and its own macros written out. |
| 163 | `more_than_reads` | function | `more_than_reads(q, macros)` | Lists the commands of a detection that do more than read, found without a Splunk: with the macros written out, and what `map` runs included. The build asks it for every rule. |
| 172 | `mitre_list` | function | `mitre_list(m)` | Turns a list or a comma-separated text of ATT&CK techniques into a list of upper-case ids. |
| 181 | `detection_problem` | function | `detection_problem(pack, d, seen)` | Checks one detection of a pack: id, title, severity, techniques, search, blanks to fill in, source and tests. Returns the first problem as text, or an empty string. Refuses a command that is not on the list of those that read. |
| 227 | `check` | function | `check(p)` | Checks a whole pack file. Returns the problems that stop an install and a list of the detections that would be parked, each with its reason. |
| 272 | `new_pack` | function | `new_pack(pid, name, license, version=None, author='', homepage='', description='')` | Returns an empty pack with its header fields filled in; the version defaults to today's date. |
| 277 | `write` | function | `write(pack, out)` | Checks a pack, leaves out detections that fail the check, writes it as a JSON file and prints a summary. Ends the program when the pack itself is not valid. |
| 291 | `from_sigma` | function | `from_sigma(folder, pid, name, license, version=None, author='', homepage='', repo_url='', skip_ids=(), description='')` | Converts a folder of Sigma rules into a pack. Leaves out rules the app already ships, rules without a log source, failed conversions and informational rules, and prints the counts. |
| 324 | `okta_filter_to_spl` | function | `okta_filter_to_spl(expr)` | Translates an Okta System Log filter into Splunk search terms. Raises ValueError for an operator or a form it does not know. |
| 353 | `_okta_mitre` | function | `_okta_mitre(threat)` | Collects the ATT&CK technique ids from the threat block of an Okta detection, sorted and each once. |
| 363 | `from_okta` | function | `from_okta(root)` | Builds a pack from a copy of Okta's customer-detections repository, with detections as medium and hunts as low. Skips and lists files it cannot convert. |
| 400 | `from_car` | function | `from_car(root)` | Builds a pack from a copy of MITRE's CAR repository, using only the analytics that have a Splunk search over Sysmon. |
| 427 | `main` | function | `main(a)` | Runs the `pack` command: checks pack files and exits with 1 when one is not valid, or builds an Okta, CAR or Sigma pack and writes it to a file. |


### pipeline/aeth_pipeline/profiles.py

*Maps field names seen in real data to the names detections filter on, with a model's help.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 45 | `_rows` | function | `_rows(path)` | Reads a CSV file with very long fields allowed and returns its rows as dicts. |
| 51 | `build_jobs` | function | `build_jobs(app_dir, observed_path, min_rules=1)` | Compares the fields detections need with the fields seen or documented for each source type. Returns one mapping job for every source not collected here that lacks some. |
| 87 | `job_text` | function | `job_text(job)` | Returns one mapping job as text for the model: source type, needed fields with rule counts and observed fields. |
| 92 | `write_bundle` | function | `write_bundle(jobs, path)` | Writes the instructions and all mapping jobs to one text file that can be pasted into a chat. |
| 97 | `check` | function | `check(jobs, answers)` | Keeps only mappings from an observed field to a needed field. Returns the accepted ones by source type and the rejected ones with the reason. |
| 119 | `_q` | function | `_q(name)` | Returns a field name ready for `props.conf`, in double quotes when it holds special characters. |
| 123 | `write_props` | function | `write_props(app_dir, accepted)` | Rewrites the generated field aliases in the app's `props.conf` from all accepted mappings: into the stanza a sourcetype has already, else into the generated block, so that no stanza stands twice. |
| 148 | `parse_answer` | function | `parse_answer(text)` | Takes the JSON object out of a model's answer and returns it. Returns an empty dict when there is none; bad JSON raises ValueError. |


### pipeline/aeth_pipeline/replay.py

*Plans a comparison of changed detections before and after, which the aethreplay command then runs.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 42 | `app_root` | function | `app_root(path)` | Returns the folder that holds the app: the path itself, the app inside it, or a .tgz unpacked to a temporary folder. Raises ValueError for an unsafe archive or when no app is there. |
| 59 | `stanzas` | function | `stanzas(text)` | Parses the text of a conf file into a dict of stanzas with their settings, and joins lines continued with a backslash. |
| 84 | `groups` | function | `groups(search)` | Returns the top-level bracketed parts of a pack's search, one per detection, without being misled by quoted text. |
| 108 | `read_app` | function | `read_app(root)` | Reads one copy of the app: every detection and saved search with title and known hits, plus its macros, props and transforms. |
| 110 | `read_app.conf` | function | `conf(name)` | Parses one file of the app's `default` folder, or returns an empty dict when it does not exist. |
| 131 | `read_app.num` | function | `num = lambda v` | Turns a catalog cell into a whole number, with 0 for anything that is not plain digits. |
| 141 | `split_args` | function | `split_args(text)` | Splits the arguments of a macro call at its commas, leaving those inside quotes or parentheses. |
| 170 | `calls` | function | `calls(spl, macros, seen=None)` | Returns the stanza names of every macro a search uses, directly or through other macros. |
| 182 | `expand` | function | `expand(spl, macros, only, depth=0)` | Replaces the chosen macros in a search by their definitions with arguments filled in. Leaves other macros and eval macros as they are. |
| 186 | `expand.put` | function | `put(m)` | Returns the text that takes the place of one macro call, itself expanded, or the call unchanged when it is not to be written out. |
| 201 | `plan` | function | `plan(before, after, baseline=0)` | Compares two copies of the app. Returns every detection whose search or macros changed with both searches, the changes that need an install, and those found on one side only. |
| 233 | `plan.real` | function | `real = lambda rules` | Returns the sorted rule ids without the entries that stand for a pack's shared end. |
| 237 | `write` | function | `write(result, path)` | Writes the replay jobs to a JSON file for the `aethreplay` command and returns how many there are. |


### pipeline/aeth_pipeline/schema.py

*Lists the field names a rule may use for each log source; lint and conversion rely on it.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 61 | `sigma_fields` | function | `sigma_fields(name)` | Returns the Sigma field names a rule may use for a log source: the mapped ones, the listed extras and, for Sysmon, the common fields. |
| 69 | `splunk_fields` | function | `splunk_fields(name)` | Returns the allowed fields of a log source under the names they have in Splunk. |
| 75 | `documented` | function | `documented(name)` | Returns the fields that are certain to exist without being seen in data: Sysmon's own names and the names Splunk derives from the classic Security and System events. |


### pipeline/aeth_pipeline/sigma_convert.py

*Converts SigmaHQ and original Sigma rules into SPL over the log source macros.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 41 | `pipeline_for` | function | `pipeline_for(name)` | Builds the pySigma pipeline that renames a log source's fields to their Splunk names. |
| 54 | `backend` | function | `backend(name)` | Returns the pySigma Splunk backend for a log source, made once and kept. |
| 60 | `detection_fields` | function | `detection_fields(det, mapping)` | Returns the sorted field names a rule's detection block uses, renamed for Splunk. |
| 74 | `mitre` | function | `mitre(tags)` | Returns the ATT&CK technique ids from a rule's tags as a comma-separated text. |
| 86 | `sanitize` | function | `sanitize(doc)` | Returns a copy of a third-party rule that pySigma accepts: tidy tags, lists where lists belong, and raw Sysmon event ids turned into the matching log source category. |
| 124 | `convert_file` | function | `convert_file(path, root, source='sigma', license='DRL-1.1', repo_url=REPO_URL)` | Converts one Sigma file into a catalog row with its search, fields and texts. The row says `converted`, `no_source` or `failed` with the error; a file that is no rule gives None. |
| 171 | `convert_all` | function | `convert_all(sigma_root, pattern=('rules*', '**', '*.yml'), source='sigma', license='DRL-1.1', repo_url=REPO_URL)` | Converts every rule file under a folder that fits the pattern and returns the rows. A broken file becomes a row marked `failed` and does not stop the run. |


### pipeline/aeth_pipeline/sigma_eval.py

*Small offline Sigma matcher that unit-tests rules against sample events without Splunk.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 27 | `_wild` | function | `_wild(pattern, value)` | Compares a value with a pattern that may hold `*` and `?`, ignoring upper and lower case. |
| 32 | `_one` | function | `_one(mods, pattern, value)` | Tests one expected value against one event value with the given Sigma modifiers, such as contains, re, cidr or windash. |
| 58 | `_field` | function | `_field(key, expected, event)` | Tests one `field: value` pair of a selection against an event. Any listed value may match, or all of them with the `all` modifier; an unknown modifier raises ValueError. |
| 70 | `_selection` | function | `_selection(sel, event)` | Tests one selection against an event: every pair of a mapping, or any mapping of a list. Raises ValueError for keywords without a field. |
| 80 | `matches` | function | `matches(detection, event)` | Returns True when a sample event satisfies a rule's detection block and condition. Raises ValueError for a condition it cannot read. |
| 87 | `matches.of` | function | `of(m)` | Works out one `1 of` or `all of` part of a condition and returns True or False as text. |


### pipeline/aeth_pipeline/splunk.py

*Splunk REST client with token authentication that the pipeline uses to validate searches.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 32 | `_NoRedirect` | class | `_NoRedirect(urllib.request.HTTPRedirectHandler)` | A URL handler that follows no redirect, so the Splunk token stays with the configured server. |
| 34 | `_NoRedirect.redirect_request` | method | `redirect_request(self, req, fp, code, msg, headers, newurl)` | Returns None, which makes a redirect answer end as an HTTP error. |
| 38 | `Splunk` | class | `Splunk(object)` | REST client for the Splunk management port with token login, used by the pipeline to check searches and to install the app. |
| 39 | `Splunk.__init__` | method | `__init__(self, cfg)` | Takes address, token variable and TLS setting from the config. Refuses plain http except to this machine; certificates are not checked for a local Splunk unless set otherwise. |
| 52 | `Splunk._req` | method | `_req(self, method, path, params=None, body=None, ctype='application/x-www-form-urlencoded')` | Sends one request with the token from the environment. Returns the status and the parsed or raw answer, also for HTTP errors; raises RuntimeError when no token is set. |
| 68 | `Splunk.parse` | method | `parse(self, spl)` | Asks Splunk's search parser whether a search is valid and only reads, its macros and what `map` runs included. Asks with a POST, and with a GET where that is refused. Returns True or False and the reason. |
| 84 | `Splunk.oneshot` | method | `oneshot(self, spl, earliest='-7d', latest='now', max_time=30, count=100)` | Runs a search and waits for its results over the given time range. Returns the rows; raises RuntimeError when the search fails. |
| 93 | `Splunk.count` | method | `count(self, spl, earliest, cap=1000, max_time=30)` | Returns how many rows a search gives in a time range, counting no further than `cap`. |
| 97 | `Splunk.rows_without_data` | method | `rows_without_data(self, spl)` | Runs a search over one second in 1970 and returns its row count, which must be 0 for a sound detection. |
| 102 | `Splunk.fields` | method | `fields(self, macro, earliest='-30d')` | Returns the sorted field names found in the first 5,000 events behind a macro. |
| 106 | `Splunk.sample` | method | `sample(self, spl, earliest='-7d', fields=None, n=20)` | Returns up to `n` events that a search finds, with only the given fields when some are named. |
| 110 | `Splunk.kv_batch_save` | method | `kv_batch_save(self, collection, docs)` | Writes several records to a KV collection of the app in one request. Returns the status and the answer. |
| 114 | `Splunk.install_app` | method | `install_app(self, package_path)` | Asks Splunk to install or update the app from a package file that the server can read. Returns the status and the answer. |


### pipeline/aeth_pipeline/tenancy.py

*Rewrites detection searches so that every result row keeps its client.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 66 | `_Skip` | class | `_Skip(Exception)` | Raised inside the client rewriter when a search cannot be changed safely. Its text is the reason that ends up in the status. |
| 73 | `_scan` | function | `_scan(text, escapes_outside=True)` | Marks every character of a search as top level, quoted, in a subsearch, in a macro call, in a comment or in parentheses. Also returns the places of the macro calls and whether everything balances. |
| 128 | `_tick_end` | function | `_tick_end(text, i)` | Returns the end of the macro call or comment that starts at a backtick, and whether it is a comment. The end is -1 when it never closes. |
| 137 | `_lstrip` | function | `_lstrip(text)` | Returns a text without the white space and comments at its start. |
| 149 | `_quote_end` | function | `_quote_end(text, i)` | Returns the position of the double quote that closes the one at `i`, or -1 when there is none. |
| 162 | `_bracket_end` | function | `_bracket_end(text, i)` | Returns the position of the bracket that closes the subsearch at `i`, or -1. Skips quotes and macro calls and counts nested brackets. |
| 188 | `_cut` | function | `_cut(text, codes)` | Cuts a text at each pipe that the scan marked as top level and returns the parts. |
| 198 | `split_pipeline` | function | `split_pipeline(spl)` | Splits a search into its top-level commands. Joining the parts with pipes gives back exactly the input. |
| 204 | `_split_checked` | function | `_split_checked(text)` | Splits a search like `split_pipeline`, but raises `_Skip` with "unparsed" when something does not balance or the split is not certain. |
| 217 | `_tokens` | function | `_tokens(text, codes=None)` | Returns the top-level words of a command with their start and end, split at white space and commas. Quotes, parentheses and subsearches stay whole. |
| 235 | `_is_word` | function | `_is_word(tok, word, codes)` | Tells whether a token is the given word, ignoring case, and stands at the top level. |
| 239 | `_unquote` | function | `_unquote(s)` | Removes one pair of matching single or double quotes around a text. |
| 243 | `_covers` | function | `_covers(patterns, name=FIELD)` | Tells whether one of the names or wildcards matches a field name, by default `aeth_client`. |
| 250 | `default_macros_path` | function | `default_macros_path()` | Returns the path of the app's own `default/macros.conf`. |
| 255 | `parse_macros` | function | `parse_macros(text)` | Parses the text of `macros.conf`. Returns for each macro its definition, argument names and whether it is an eval macro. |
| 290 | `load_macros` | function | `load_macros(path=None)` | Reads a `macros.conf`, by default the app's own, and keeps the macros for later calls of `add_client`. |
| 298 | `_split_args` | function | `_split_args(text)` | Splits the arguments of a macro call at its top-level commas and trims them. |
| 309 | `_expand` | function | `_expand(text, macros, used, depth=0)` | Replaces every macro call in a text by its definition, up to eight levels deep, and notes the names used. Raises `_Skip` for a macro that is unknown or eval-based. |
| 344 | `_kind` | function | `_kind(text, base=False)` | Returns the lower-case command name of one part of a search. The first part counts as `search`, and `fields -` gets a name of its own; raises `_Skip` when no name can be read. |
| 361 | `_by_list` | function | `_by_list(text, cmd)` | Returns the tokens after BY in a stats-like command, or None when there is no BY. Raises `_Skip` when the clause cannot be read with certainty. |
| 383 | `_append` | function | `_append(seg, text)` | Inserts a text after the last word of a command, before any trailing space or comment. |
| 389 | `_carry_stats` | function | `_carry_stats(seg, expanded, cmd)` | Adds `aeth_client` to the BY list of a stats command, or adds a BY clause when it has none. |
| 398 | `_carry_list` | function | `_carry_list(seg, expanded, cmd)` | Adds `aeth_client` to a `table` or `fields` command unless a listed name or wildcard already covers it. |
| 410 | `_carry_dedup` | function | `_carry_dedup(seg, expanded)` | Adds `aeth_client` to the field list of a `dedup` command. Raises `_Skip` when the list comes from a macro or cannot be read. |
| 432 | `_check_tstats` | function | `_check_tstats(expanded)` | Raises `_Skip` when a `tstats` command uses `prestats` or `append`, whose results cannot carry a client. |
| 441 | `_carry_tstats` | function | `_carry_tstats(seg, expanded)` | Adds `index` to the BY list of a `tstats` command, because the client is worked out from the index. Leaves it alone when it is listed already. |
| 452 | `_touches_event_fields` | function | `_touches_event_fields(cmd, text)` | Tells whether a command may change index, host or source type, so that the client has to be read before it. Answers True when in doubt. |
| 469 | `_check_keeps_client` | function | `_check_keeps_client(cmd, text)` | Raises `_Skip` when a later command would drop or change `aeth_client`, for example through a wildcard or by working on every field. |
| 498 | `_check_foreach` | function | `_check_foreach(text)` | Raises `_Skip` unless a `foreach` command ends in one template that holds only `eval` commands. |
| 517 | `_Seg` | class |  | One top-level part of a search: its text, the text with macros written out, the commands that gives, the macros used and whether it starts with one. |
| 521 | `_read` | function | `_read(spl, macros)` | Splits a search into `_Seg` objects with their macros expanded. Also returns whether it starts with a generating command. |
| 544 | `_rewrite` | function | `_rewrite(spl, macros)` | Inserts the client macro into a search and carries the field through every later command. Returns the new text, or None when the search returns plain events; raises `_Skip` when it cannot. |
| 620 | `commands` | function | `commands(spl, macros=None)` | Returns the name and text of every top-level command of a search with macros expanded, or None when it cannot be read with certainty. |
| 637 | `has_subsearch` | function | `has_subsearch(text)` | Returns True when a text holds a subsearch outside quotes, comments and macro calls. |
| 642 | `add_client` | function | `add_client(spl, macros=None)` | Rewrites a detection's search so that every row keeps its client. Returns the text and `raw`, `rewritten` or `skipped:` with the reason; a skipped search comes back unchanged. |


### pipeline/aeth_pipeline/texts.py

*Keeps detection descriptions and false-positive notes whole, cutting only runaway texts at sentence ends.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 38 | `plain` | function | `plain(text)` | Turns a text into one line with single spaces and writes a Markdown link as name and address. None becomes an empty text. |
| 44 | `last_sentence` | function | `last_sentence(text, limit=None)` | Returns the text up to the last full sentence that ends within the limit, or an empty string. Does not take an abbreviation for a sentence end. |
| 55 | `whole_words` | function | `whole_words(text, limit)` | Returns as many whole words as fit into the limit, without punctuation at the end. |
| 63 | `shorten` | function | `shorten(text, limit)` | Returns a text whole when it fits. Otherwise returns its complete sentences or words within the limit and a note that the rest is in the original rule. |
| 75 | `line` | function | `line(text, limit)` | Returns a title or name whole, or as many whole words as fit and three dots. |
| 83 | `people` | function | `people(value)` | Returns the authors of a rule as one line, from a single name or a list of names. |
| 90 | `joined` | function | `joined(items, limit)` | Joins a list of notes with semicolons. Leaves out whole notes that do not fit and says that the text was shortened. |
| 109 | `guide` | function | `guide(answer)` | Returns a model's triage guide as JSON text with the parts triage, false_positives and response, each shortened at a line or sentence. |
| 122 | `of_answer` | function | `of_answer(answer)` | Picks and trims the fields a model gives with a new detection: title, description, false positives, severity, techniques and macro. |
| 129 | `of_rule` | function | `of_rule(doc)` | Returns description, false-positive note and data source of a rule file, for ESCU and Sigma. The data source is None for Sigma. |
| 138 | `refill` | function | `refill(rows, roots)` | Reads texts that an older release had cut again from their rule files, or drops the half sentence when the file is missing. Changes the rows and returns both counts. |


### pipeline/aeth_pipeline/worker.py

*Resumable queue of model jobs whose answers are accepted only after the same checks as imported rules.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 52 | `connect` | function | `connect(state_dir)` | Opens the job queue `state/jobs.db` (SQLite) and creates its table when it is new. Returns the connection. |
| 61 | `enqueue` | function | `enqueue(db, kind, rule_id, payload)` | Adds one job to the queue. Does nothing when the same kind of job for the same rule is already there. |
| 66 | `plan` | function | `plan(db, catalog, validation, techniques=None)` | Queues the model work the catalog calls for: failed conversions, data-model rewrites, noisy rules, missing triage guides and uncovered techniques. Returns the number of jobs named. |
| 86 | `referenced_fields` | function | `referenced_fields(spl)` | Returns the field names that the base search, before the first pipe, compares with something. |
| 92 | `Gate` | class | `Gate(object)` | Checks every search a model wrote before it is accepted. Holds the Splunk client, the known fields per macro and the noise limit. |
| 95 | `Gate.__init__` | method | `__init__(self, splunk, inventory, noise_limit=build.NOISE_LIMIT)` | Keeps the Splunk client, the field inventory and the limit of hits in seven days. |
| 98 | `Gate.fields_for` | method | `fields_for(self, macro)` | Returns the set of fields behind a macro and asks Splunk for them the first time. |
| 103 | `Gate.check` | method | `check(self, spl, allowed_macros)` | Checks a model's search: allowed macro, no forbidden command, valid syntax, known fields, no rows without data and not noisy. Returns True or False with the reason or the hit counts. |
| 129 | `macro_menu` | function | `macro_menu(gate, names)` | Returns one line for each macro with up to 150 of its fields, as the choice shown to the model. |
| 133 | `prompt` | function | `prompt(kind, job, gate)` | Builds the text sent to the model for one job of the given kind. Returns it with the macros the answer may use; a noisy rule's job includes sample events from Splunk, once the rule was read and does no more than read. |
| 171 | `run` | function | `run(db, providers, routing, gate, state_dir, kinds=None, limit=None, log=print)` | Works through the queue: asks the provider set for each kind, checks the answer and appends accepted ones to `state/overrides.jsonl`. Tries a job up to three times and returns how many were handled. |
| 215 | `status` | function | `status(db)` | Returns the number of jobs for each kind and state from the queue. |
| 219 | `export_bundle` | function | `export_bundle(db, gate, kind, limit, path)` | Writes pending jobs of one kind as a text file with JSON tasks for a person to paste into ChatGPT. Returns how many tasks it holds. |
| 232 | `import_answers` | function | `import_answers(db, gate, path, state_dir, provider_name='astra')` | Reads a JSON file of answers, checks each against its pending job and appends the accepted ones to `state/overrides.jsonl`. Returns how many were accepted. |
| 257 | `allowed_macros` | function | `allowed_macros()` | Returns the names of the log source macros whose data is collected here, the only ones a model may use. |


### pipeline/tools/astra_packs/vendor_case.py

*Restores the vendor's capitalisation of field names in converted Panther rules and their tests.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 41 | `spelling` | function | `spelling(source)` | Returns a map from the all-lower-case form of each field name part to the way Okta or CloudTrail writes it. |
| 46 | `_outside_values` | function | `_outside_values(search, change)` | Applies a change to a search everywhere except in double-quoted values. A quoted name after `path=`, `input=` or `output=` is changed too. |
| 58 | `fix_search` | function | `fix_search(search, source)` | Returns a search with its field names in the vendor's spelling, because Splunk tells upper from lower case in field names. |
| 65 | `fix_event` | function | `fix_event(event, source)` | Returns a test event with its keys in the vendor's spelling, at every level. |
| 74 | `fix` | function | `fix(pack)` | Corrects the field names in all searches and test events of a pack in place. Returns the ids of the detections whose search changed. |


### pipeline/tools/attack_data/fetch_attack_data.py

*Downloads the attack_data files in the manifest, resuming where it stopped.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 26 | `fetch` | function | `fetch(m)` | Downloads one dataset file with curl, going on from a partial file and trying up to three times. Checks the size against the manifest and updates the shared counts. |
| 46 | `report` | function | `report(finished)` | Writes the counts of done and failed files, the size and the time to `fetch_progress.json` next to the script. |


### pipeline/tools/browser_validate.js

*Validator pasted into the browser console that checks converted detections when port 8089 is unreachable.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 30 | `one` | function | `one = function (q, earliest, latest, maxTime)` | Runs one search through Splunk Web's REST proxy with the signed-in admin's session and returns its rows. Throws an error with Splunk's messages when it fails. |
| 46 | `outside` | function | `outside(q)` | The same as `outside()` in `packs.py`, for the browser. |
| 57 | `strange` | function | `strange(q)` | Finds the words of a search that stand where a command stands and are not on the list `READS`, read as Splunk reads: a pipe or bracket inside double quotes or behind a backslash is text, a comment is nothing, an apostrophe holds nothing. Names `dnslookup` too. |
| 63 | `mapped` | function | `mapped = function q` | The same as `mapped()` in `packs.py`, for the browser. |
| 70 | `tables` | function | `tables = function (q, command)` | The same as `tables()` in `packs.py`, for the browser. |
| 74 | `baseline` | function | `baseline = function q` | The same as `baseline()` in `packs.py`, for the browser. |
| 75 | `baseline.n` | function | `n = function w` | Counts how often one command is among the words found. |
| 81 | `refused` | function | `refused = function (q)` | Asks Splunk's parser about a search, and about what a `map` in it runs, before it is run. Returns why not, or an empty string. |
| 94 | `count` | function | `count = function (q, e, l, cap, mt)` | Runs a search with a row cap and returns how many rows it gave in the time range. |
| 103 | `flush` | function | `flush = function ()` | Saves the collected results to the KV collection `aeth_validation` in one request, and counts them or notes the error in `window.__V`. |
| 109 | `work` | function | `work = function ()` | Takes rules from the shared list one by one and checks syntax and whether they only read, empty rows, local and BOTS hits and the unit test. Saves after every 40 results; four of these run side by side. |

---

[Contents](README.md) | [Back: Page scripts](29-page-scripts.md) | [Next: Tools and Sysmon scripts](31-tools-and-sysmon-scripts.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
