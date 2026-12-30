# All messages of the pack loader

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

### A.9 All messages of the pack loader

#### About the file: "This pack cannot be installed"

Nothing was changed. Correct the file and choose it again. One file can bring several of these messages.

| Message | Reason | Cure |
|---|---|---|
| The file is larger than 8 MB: not a pack this page installs. | | Split the pack: two files with two ids. |
| The file could not be read. | The browser could not open it. | Copy it to a folder of your own and try again. |
| The file is not JSON: ... | A comma too many or too few, a quote that is not closed, a single `\`, a comment. The browser names the place. | `python3 -m json.tool my.aethpack.json` names the line. Backslashes: see A.2. |
| The pack could not be read: ... | A pack of the app's own shelf could not be loaded. | Reload the page. If it stays, the app was not installed whole. |
| This is not a pack file: it has to be a JSON object. | The file begins with `[`, or holds only a text. | It has to begin with `{`. |
| "aeth_pack": 1 is missing: this does not look like an Aeternae SOC pack. | The key is missing, or it is `"1"` in quotes. | `"aeth_pack": 1` |
| id: lower-case letters, digits and _ only, 3 to 31 characters, starting with a letter. | Capital letters, a hyphen or a space in the pack's `id`. | `"my_rules"` |
| name: letters, digits, spaces and _ . , ( ) & + - only, 3 to 80 characters. | A colon, a quote, a slash or an accented letter in the pack's `name`. | Leave them out. |
| version: for example 1.0.0 or 2026.12.22. | Missing, longer than 31 characters, or with a space. | `"1.0.0"` |
| license is missing: a pack must say under which licence its detections may be used. | | Write one. For your own rules at home: `"CC0-1.0"`. |
| sources must be an object. | A list `[ ]` instead of `{ }`. | `"sources": { "name": { ... } }` |
| source "...": its short name is 2 to 41 lower-case letters, digits and _, starting with a letter. | | Rename it, also in the detections. |
| source "...": uses must name one of the app's own source macros (aeth_ls_... or aeth_escu_src_...). | Another macro, or backquotes around the name. | Only the name. To use a macro of your own, leave `source` out and begin the search with it. |
| source "...": find says what selects its events (for example sourcetype="OktaIM2:log"), without \| \` [ ]. | `find` is missing, too short, too long, or holds a pipe, a macro or a subsearch. | Only search terms. Everything else goes into the search. |
| detections is empty. | The key is missing, misspelt or `[]`. | |
| More than 2,000 detections in one pack: split it. | | Two files with two ids. |

#### About one detection in the file: "Will be parked"

The pack can be installed; this detection will not run.

| Message | Reason | Cure |
|---|---|---|
| is not an object | A text or a number stands where `{ }` should. | |
| id: letters, digits and _ . - only, 2 to 81 characters | Missing, a single character, or a space in it. | |
| id is used twice in this pack | Two detections with one id. | Give the second one an id of its own. If you install it as it is, the one that is live keeps the id, and the parked one is listed with `~2` behind it. |
| title: 3 to 200 characters | | |
| severity must be critical, high, medium or low | Missing, `High` with a capital letter, or `informational`. | |
| mitre: technique ids like T1059 or T1059.001 | The name of a technique or tactic instead of its number. | |
| search: 3 to 20,000 characters | | |
| the search must only look: it may not delete, write, send or run anything (found "...") | One of the forbidden commands (A.3), or the same word after a `\|` inside quotes. | Take the command out. In a regular expression put that word first. |
| the search must only look: ... is not one of the commands that a pack may use | A command that is not on the list in A.3, or `dnslookup`. | Take it out. A command of an add-on cannot be used in a pack: make an alert of your own from the search (B). |
| the search has an unpaired [ ] or " | A bracket or a quote is missing. In JSON a quote inside the search is `\"`. | |
| source "..." is not in this pack's sources | Misspelt, or the source is missing in the head. | |
| a search that starts with \| cannot have a source | | Take `source` out, and let the search name its logs. |
| without a source the search must start with index=, a macro or \| | | Give it a `source`, or begin with `index=...`. |
| tests: 1 to 12 of them | An empty list, or more than 12. | Leave `tests` out if there are none. |
| tests: each needs "event" (the log event as a JSON object) and "expect" (true or false) | `"true"` in quotes, or the event as a text. | |
| a search that starts with \| cannot have tests | | Leave them out. |

#### From this Splunk: parked during the installation

These are explained in A.7: "Splunk does not accept the search: ...", "The search must only look: written out by Splunk it uses ...", "It fails when run: ...", "It finds something even where there is no data, so it
would alert every hour.", "It fails on real data: ...", "Too noisy here: more than 10 results in the last 24 hours. Tune its search in the pack file,
then update the pack.", "Its own test could not be run: ...", "Fails its own test: ...", "Too slow here: ...".

#### The installation stopped

The message begins with "Not installed:". Its end says how things stand:

| End of the message | Meaning |
|---|---|
| Nothing was changed. Try again in a minute. | It stopped during the tries. An installed version goes on running. |
| Version ... was being replaced and may no longer be whole: ... Press the button again. | It stopped while the new version was written. The list shows the old one as "(incomplete)" until the pack is installed again. |
| If the pack shows up half done in the list above, remove it, then try again. | It stopped while a pack that was not there before was written. |

The reasons:

| Message | Reason | Cure |
|---|---|---|
| Splunk could not check "...": ... | Splunk was busy, starting or did not answer, or refused the question. | Wait a minute, try again. After a refusal sign in again as admin. |
| the installed packs could not be read: ... | The KV store is starting, or you were signed out. | The same. |
| could not write a source macro: ... | You are not an admin, or Splunk refused the macro. | Sign in as admin. |
| could not write the detections: ... | The KV store is not running, or you were signed out. | Sign in again. If it stays, restart Splunk once and look at its messages about the KV store. |
| could not schedule a search: ... already exists | A search of that name belongs to somebody else in this app. Searches that an earlier, broken installation left behind are cleared away first. | Under `Settings > Searches, reports, and alerts` choose the app and the owner "All", find `AETHP <pack id>`, look whose they are, delete them, and install again. |
| could not schedule a search: ... | Splunk refused it for another reason, which it names. | Read the reason. |

#### In the list of packs

| Message | Reason | Cure |
|---|---|---|
| Could not read the installed packs: ... | The KV store is starting, or Splunk refused it. | "This page looks again by itself.": wait, it does so for about three minutes. Then, and after a refusal, press **Read again**; after a refusal sign in as admin first. |
| Could not read them: ... | The same, for the parked ones. | Click the number again. |
| No record says which. Install the pack again to try every detection. | The parked ones have mistakes that did not allow a record, for example a wrong id or severity. | Choose the file again: the preview names them under **Will be parked**. |
| Not changed: ... Nothing was changed. | The list of installed packs or of the pack's searches could not be read, or the pack is not in the list any more. | Press the button again. |
| Not switched off completely: ..., or on | A search or the pack's record could not be written, or the answer was lost. Some of its searches may be switched already. | The page has read the list again: press the same button again, it goes over all of the pack's searches. If the list could not be read, press **Read again** first and look at the row. |
| Switched off: ... Only the last answer of Splunk was lost (...)., or on | It is done. | Nothing. |
| Not removed: ... Nothing was changed. | It stopped before anything was deleted. | Wait a minute, press **Remove** again. |
| Not removed completely: ... | A search, the detections or a source could not be deleted. The pack stays in the list, so that you can remove it again. | Press **Remove** again. |

#### On the command line

| Output of `pack check` or `pack sigma` | Meaning |
|---|---|
| `fine, 0 detections would be parked by the file check` | The form is right. |
| `fine, 3 detections would be parked by the file check` | The pack can be installed; the lines under it name up to 20 detections and why. |
| `cannot be installed: ...` | The reasons, as in the first table. Exit code 1. |
| `pack ... is not valid: ...` | `pack sigma` stops before it writes a file: mostly a missing `--id`, `--name` or `--license`. |
| `TypeError: expected str, bytes or os.PathLike object, not NoneType` | `--out` is missing. |
