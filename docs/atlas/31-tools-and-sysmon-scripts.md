[Contents](README.md) | [Back: Detection pipeline](30-detection-pipeline.md) | [Next: Tests](32-tests.md)

## Tools and Sysmon scripts

Checks, release tooling and the Sysmon installers. 14 entries in 3 files.


### sysmon/install-sysmon.ps1

*Installs Sysmon with the SwiftOnSecurity configuration and turns on the Task Scheduler log.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 21 | `Say` | function |  | Prints a line with the time and appends it to `install-sysmon.log` next to the script. |


### sysmon/upgrade-sysmon-config.ps1

*Switches an installed Sysmon to the fuller sysmon-modular configuration and keeps the old one.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 24 | `Say` | function |  | Prints a line with the time and appends it to `upgrade-sysmon-config.log` next to the script. |


### tools/check_app.py

*Checks the app folder or package offline against AppInspect-like rules; developers and CI run it.*

| Line | Name | Kind | Signature | What it does |
|---|---|---|---|---|
| 54 | `read_app` | function | `read_app(path)` | Reads an app folder or package into memory. Returns each file's bytes and mode, the folder name and whether it was a package; links and unsafe paths get the mode -1. |
| 76 | `python_required` | function | `python_required(kv)` | Returns what is wrong with the `python.required` of a stanza that runs a script: missing, an unknown version, or neither 3.13 nor 3.14. Empty when nothing is. |
| 86 | `stanzas` | function | `stanzas(text, faults=None)` | Parses a conf file into a list of stanzas with their settings and line numbers. Raises ValueError for a line that is no setting, and notes in `faults` a stanza or key that stands twice and a blank after a line's last backslash. |
| 114 | `detections_source` | function | `detections_source(files, build, version)` | Returns what is wrong with the file that names the download of the detections: missing, damaged, unknown or missing keys, odd values, or another build or version than `app.conf`. |
| 133 | `png_size` | function | `png_size(data)` | Returns width and height from the header of a PNG file, or None when the data is not a PNG. |
| 137 | `check` | function | `check(path)` | Checks an app against the rules Splunk's AppInspect applies, and one of Splunkbase's upload page: files, conf files, version, Python versions, scripts, inputs, indexes, pages, icons, paths, the file that names the detections, that `app.conf` does not switch `check_for_updates` off, and that a list of roles on a line of the key `access` in the permissions names `admin` and `sc_admin` together or neither. Returns a list of errors and notes. |
| 140 | `check.err` | function | `err = lambda m` | Adds one finding of the level `error`, which makes the check fail. |
| 140 | `check.note` | function | `note = lambda m` | Adds one finding of the level `note`, which a person has to judge. |
| 142 | `check.text` | function | `text = lambda rel` | Returns the contents of one file of the app as text. |
| 174 | `check.get` | function | `get = lambda s, k` | Returns one setting from `app.conf`, or an empty string when it is not set. |
| 213 | `check.scripted` | function | `scripted = lambda s` | Returns True when an inputs stanza is a scripted input, which starts with `script://`. |
| 266 | `main` | function | `main(argv)` | Checks the given path, or the app of this repository, prints every finding and a total. Returns 1 when there is an error. |

---

[Contents](README.md) | [Back: Detection pipeline](30-detection-pipeline.md) | [Next: Tests](32-tests.md)

Aeternae SOC Community Edition, version 0.11.0 build 185. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
