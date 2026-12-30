# Sigma rules into a pack, and rules for the pipeline

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

### A.6 Sigma rules into a pack, and rules for the pipeline

#### What Sigma is

Sigma is a public format for detections. A Sigma rule says in YAML what to look for, without saying in which product. Thousands of such rules are free
to use. The app comes with those of SigmaHQ, Hayabusa and others. When you find a collection that is not in the app, or your team writes its own, one
command turns the folder into a pack.

You need the app's source, Python 3, and once `pip install -r requirements.txt` in the folder `pipeline/`. You do not need a Splunk for it.

#### Step 1: convert

```text
cd pipeline
python3 -m aeth_pipeline pack sigma our-rules \
    --id our_sigma --name "Our Sigma rules" --license "DRL-1.1" \
    --author "Example Security Team" --version 1.0.0 \
    --homepage https://example.org/our-rules \
    --repo-url https://example.org/our-rules/blob/main/ \
    --out our_sigma.aethpack.json
```

| Option | Needed | What it is |
|---|---|---|
| the folder | yes | Every file in it and in its subfolders whose name ends in `.yml`. Files that end in `.yaml` are not read: rename them. |
| `--id`, `--name`, `--license` | yes | As in the head of a pack (A.3). |
| `--out` | yes | The file to write. |
| `--version` | no | Without it: today's date, for example `2026.12.24`. |
| `--author`, `--homepage`, `--description` | no | As in the head of a pack. |
| `--repo-url` | no | Address of the folder on the web. The file's path is put behind it, and the result becomes `reference`, the link on every alert. |
| `--catalog` | no | The list of rules the app already has. Default: `state/catalog.json`. |

#### Step 2: read the report

The command answers in two lines. This is a real run over eight files:

```text
sigma our-rules: 0 already shipped, 1 no log source, 1 not converted, 1 informational
our_sigma: 3 detections, 0 left out (none) -> our_sigma.aethpack.json
```

| Word | What happened to these rules | What you can do |
|---|---|---|
| `already shipped` | The app has a rule with the same id. It is left out, or you would get every alert twice. | Nothing. |
| `no log source` | The rule's `logsource` names a product that the app has no source for. | Write this detection by hand, with a source of your own (A.4). |
| `not converted` | The converter does not understand the rule, for example a mistake in `condition`, or broken YAML. | Ask for the reason, see below. |
| `informational` | Its level is `informational`: it labels an event and is no reason for an alert. | Raise the level in the rule if you want it. |
| `left out` | The converted rule breaks a rule of the pack format. The first three are named with the reason. | See A.9. |

Two kinds are left out without being counted: files without a `detection` part, such as Sigma *correlation* rules, and the second file with the same
id. That is why the numbers can add up to less than the number of files.

`already shipped` needs the list `state/catalog.json`. A fresh copy of the source does not have it: run `python3 -m aeth_pipeline fetch` and then
`python3 -m aeth_pipeline convert` once. Without the list nothing is left out for this reason.

To see why one rule was not converted:

```text
$ python3 -c "from aeth_pipeline import sigma_convert as s; \
  print(s.convert_file('our-rules/x.yml', 'our-rules', 'x')['error'])"
SigmaConditionError: Detection 'selectionn' not defined in detections
```

#### What becomes of a rule

| In the Sigma rule | In the pack | |
|---|---|---|
| `id` | `id` | Without an id one is made from the file's path. Then a renamed file is a new detection. |
| `title` | `title` | at most 200 characters |
| `level` | `severity` | `critical`, `high`, `medium`, `low`; without a level: `medium` |
| `tags`: `attack.t1059.005` | `mitre`: `T1059.005` | tags for tactics are dropped |
| `logsource` | `source` with `uses` | the app's source that fits best |
| `detection` | `search` | field names become the ones Splunk has: `EventID` becomes `EventCode`, `cs-uri-stem` becomes `uri_path` |
| `description`, `falsepositives` | the same | shortened only when very long, and then at the end of a sentence |
| `author` | `author` | kept, because the licences ask for it |
| the file's path | `reference` | with `--repo-url` |

An example. This rule:

```yaml
logsource:
    product: windows
    category: process_creation
detection:
    selection:
        ParentImage|endswith: ['\chrome.exe', '\msedge.exe']
        Image|endswith: ['\wscript.exe', '\cscript.exe']
    condition: selection
```

becomes the source `aeth_ls_windows_process_creation` and this search:

```spl
(ParentImage IN ("*\\chrome.exe", "*\\msedge.exe")) (Image IN ("*\\wscript.exe", "*\\cscript.exe"))
```

#### Step 3: look at it, add tests, check, install

1. Read a few converted searches in the file. Conversion is mechanical: it does not know whether a rule is noisy at your place.
2. Converted detections bring no tests. Add some to those you depend on (A.5).
3. Some authors leave a gap to be filled in, such as `<insert your ...>` or `your_index`. Look for `<insert` and `your_` in the file. Such a detection
   finds nothing, or everything, until you fill the gap.
4. Check the form: `python3 -m aeth_pipeline pack check our_sigma.aethpack.json`. It accepts several files at once and ends with exit code 1 when one
   cannot be installed.
5. Install it (A.7).

Two more collections have a converter of their own: `pack okta FOLDER --out FILE` for Okta's *customer-detections*, and `pack car FOLDER --out FILE`
for the MITRE *Cyber Analytics Repository*. Both results already come with the app.

#### Licences: what you must keep

A detection is somebody's work. The app refuses a pack without a licence, but it does not read the licence for you. The usual ones, in short:

| Licence | When you pass the pack on | In the pack file |
|---|---|---|
| DRL 1.1 (Sigma, Hayabusa) | Keep the author, a link to the rule or the rule set, and the name of the licence with its text or a link. This counts for changed rules too. | `author`, `reference`, `license` of each detection |
| | When you *use* the rules, messages about matches have to name the author. The app does: author, licence and link stand on every alert. | `author` |
| Apache 2.0 | Give a copy of the licence, keep the notices, and say that you changed something. | `license`, `author`; "changed by ..." in `description` |
| MIT | Keep the copyright notice and the licence text. | `license`, `author`; put the text next to the pack |
| CC0 1.0 | Nothing is asked for. Naming the author is polite. | `license` |
| GPL 3.0 | Whoever gets the pack must get it under the GPL as well. Keep such rules in a pack of their own; do not mix them with others. | `license` |
| None stated | Then nobody gave you permission to pass it on. Ask the author. | do not share it |

When a pack mixes rules from several places, give each detection its own `license` and `author`. The texts of the common licences lie in the folder
`licenses/` of the source. This is a summary by people who are not lawyers.

#### Rules for the pipeline

A rule in the pipeline becomes part of the app. Choose this way when you change the app itself, or want to send a detection to its authors.

```text
 rules/aeth/<area>/<name>.yml
        |
        |  lint        offline: form, field names, conversion, your test events
        v
        |  convert     every rule set becomes one list      (needs: fetch, once)
        v
        |  validate    each new search is tried on a Splunk (needs: a token)
        v
        |  build       live rules are packed, 20 to a search, and split per client
        v
 aeternae_threat_hunting.tgz  ---- install like any upgrade of the app
```

The full rules are in `pipeline/RULE_WRITING.md`. The most important ones:

1. **One Sigma file per rule**, in `pipeline/rules/aeth/<area>/`, named `<category>_<short_name>.yml`. The file in `rules/aeth/_example/` is the
   pattern to copy.
2. **Required keys**: `title` (at most 100 characters, used once), `id` (a new UUID), `status`, `description`, `author`, `date`, `tags` (at least one
   ATT&CK technique), `logsource`, `detection`, `falsepositives`, `level` (`low`, `medium`, `high`, `critical`), and `aeth_tests`.
3. **Only sources and fields from the table** in `RULE_WRITING.md`: the Windows logs, Sysmon and the web server's access log. For anything else write
   a pack.
4. **Allowed modifiers**: `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `windash`, `exists`. No words without a field, no counting, no
   time windows.
5. **Tests are not optional**: at least one event under `aeth_tests: match` and one under `aeth_tests: no_match`. They use Sigma's field names.

Check your rules. This needs no Splunk:

```text
$ python3 -m aeth_pipeline lint rules/aeth/my_area
FAIL proc_creation_my_rule.yml
     - tags need at least one attack.tNNNN technique
     - fields not in the windows_process_creation schema: ['CommandLineX']
     - aeth_tests.match[0] did not match but should
1 rule(s), 1 failing
```

Then build the app with them. The commands run in the folder `pipeline/` and need Python 3.11 or newer, a filled in `config.toml` (copy
`config.example.toml`) and a Splunk token in the environment variable `AETH_SPLUNK_TOKEN`:

| Command | What it does |
|---|---|
| `fetch` | Downloads the public rule sets. Once. |
| `convert` | Turns them and your rules into one list, `state/catalog.json`. |
| `validate` | Tries every search that has no result yet on your Splunk: does it parse, is it silent without data, how often did it fire in the last 7 days, do its tests pass? The first time this takes about an hour. A new rule of your own is not tested yet at this point: see below. |
| `build` | Writes the detections into the app and packs it: `state/aeternae_threat_hunting.tgz`. |
| `deploy` | Installs the package in the Splunk named in `config.toml`. |

A rule of yours is live after the build only if it passed `validate`: its tests have to pass, and it may have fired at most 25 times in 7 days. The
Detections page says why the others are not. Run `validate` before `build`: without its results every detection would be parked as "not validated", so `build` stops with an error when `state/validation.csv` is missing or empty.

The tests of a new or changed rule reach Splunk through a lookup that `build` writes. So for rules of your own go round twice: `convert`, `validate`, `build`, then
`validate --all` and `build` again. After the first round such a rule is parked as `not_tested`.

> The next release of the app does not contain your rules. After an upgrade you have to build again. That is the main reason to prefer a pack.
