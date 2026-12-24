[Contents](README.md) | [Back: Detection pipeline](30-detection-pipeline.md) | [Next: Tests](32-tests.md)

## Tools and Sysmon scripts

Checks, release tooling and the Sysmon installers. 12 entries in 3 files.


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
| 46 | `read_app` | function | `read_app(path)` | Reads an app folder or package into memory. Returns each file's bytes and mode, the folder name and whether it was a package; links and unsafe paths get the mode -1. |
| 68 | `stanzas` | function | `stanzas(text)` | Parses a conf file into a list of stanzas with their settings and line numbers. Raises ValueError for a line that is no setting. |
| 87 | `png_size` | function | `png_size(data)` | Returns width and height from the header of a PNG file, or None when the data is not a PNG. |
| 91 | `check` | function | `check(path)` | Checks an app against the rules Splunk's AppInspect applies: files, conf files, version, scripts, inputs, indexes, pages, icons and paths. Returns a list of errors and notes. |
| 94 | `check.err` | function | `err = lambda m` | Adds one finding of the level `error`, which makes the check fail. |
| 94 | `check.note` | function | `note = lambda m` | Adds one finding of the level `note`, which a person has to judge. |
| 96 | `check.text` | function | `text = lambda rel` | Returns the contents of one file of the app as text. |
| 130 | `check.get` | function | `get = lambda s, k` | Returns one setting from `app.conf`, or an empty string when it is not set. |
| 161 | `check.scripted` | function | `scripted = lambda s` | Returns True when an inputs stanza is a scripted input, which starts with `script://`. |
| 205 | `main` | function | `main(argv)` | Checks the given path, or the app of this repository, prints every finding and a total. Returns 1 when there is an error. |

---

[Contents](README.md) | [Back: Detection pipeline](30-detection-pipeline.md) | [Next: Tests](32-tests.md)

Aeternae SOC Community Edition, version 0.11.0 build 176. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
