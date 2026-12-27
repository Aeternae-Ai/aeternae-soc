# Third-party content in Aeternae SOC

The app itself, with Aeternae's own detections (`pipeline/rules/aeth`, source `aeth`), is Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research),
Joshua Ragland and Ashley Perez, under the GNU General Public License, version 3: `LICENSE` and `LICENSING.md`. This file is about the rest.

The app brings detections and data converted from the projects below, and a few files as they are. Each keeps its own licence;
the app's own licence does not replace them. The texts are in `licenses/`. Source, licence, author and address of every
converted rule are in `lookups/aeth_detections.csv` (columns `source`, `license`, `author`, `reference`) and are shown on its page
and on the alerts it opens. A pack names them in its own file.

## In the app

| Content | Used for | Licence |
|---|---|---|
| [SigmaHQ rules](https://github.com/SigmaHQ/sigma) | detections (`sigma`) | Detection Rule License (DRL) 1.1, `licenses/DRL-1.1.md`: keep the author and the source of each rule |
| [Splunk Security Content](https://github.com/splunk/security_content) (ESCU) | detections (`escu`), data source definitions (`aeth_known_data.csv`), the lookups `escu_*.csv` | Apache License 2.0, `licenses/Apache-2.0.txt` |
| [Hayabusa rules](https://github.com/Yamato-Security/hayabusa-rules) (Yamato Security) | detections (`hayabusa`) | DRL 1.1 |
| [SIGMA-detection-rules](https://github.com/mdecrevoisier/SIGMA-detection-rules) (mdecrevoisier) | detections (`mdecrevoisier`) | CC0 1.0, `licenses/CC0-1.0.txt` |
| [LOLRMM](https://github.com/magicsword-io/LOLRMM), [LOLDrivers](https://github.com/magicsword-io/LOLDrivers) | detections (`lolrmm`, `loldrivers`) | Apache License 2.0 |
| [MITRE ATT&CK](https://attack.mitre.org) | names of techniques in `aeth_attack.csv` | `licenses/MITRE-ATTACK.txt`. © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. |
| [Splunk SDK for Python](https://github.com/splunk/splunk-sdk-python) 2.1.1 (`bin/lib/splunklib`) | search commands and alert actions | Apache License 2.0, `bin/lib/splunklib/LICENSE`. Unchanged |
| [six](https://github.com/benjaminp/six) 1.14 (inside the SDK) | the same | MIT, `licenses/MIT-six.txt` |
| [deprecation](https://github.com/briancurtin/deprecation) 2.1.0 (`bin/lib/deprecation.py`), Brian Curtin | the SDK's `results.py` needs it | Apache License 2.0, `bin/lib/deprecation.LICENSE`. Unchanged |
| [packaging](https://github.com/pypa/packaging) 24.0 (`bin/lib/packaging`), Donald Stufft and individual contributors | `deprecation` needs it | Apache License 2.0 or BSD 2-Clause, `bin/lib/packaging/LICENSE`. Three of its files, unchanged: `__init__.py`, `version.py`, `_structures.py` |

## Packs that come with it (Setup > Detection packs)

Converted from the projects' own languages into Splunk searches; what was changed is in `PACKS.md`.

| Pack | From | Licence |
|---|---|---|
| Panther analysis rules | [panther-labs/panther-analysis](https://github.com/panther-labs/panther-analysis) | Apache License 2.0 |
| Okta customer detections | [okta/customer-detections](https://github.com/okta/customer-detections) | Apache License 2.0, Copyright 2025 Okta, Inc. |
| MITRE Cyber Analytics Repository | [mitre-attack/car](https://github.com/mitre-attack/car) | Apache License 2.0, with `licenses/NOTICE-MITRE-CAR.txt` |
| Microsoft Sentinel rules | [Azure/Azure-Sentinel](https://github.com/Azure/Azure-Sentinel) | MIT, `licenses/MIT-Microsoft-Azure-Sentinel.txt` |

## Beside the app, in the repository

| Content | Where | Licence |
|---|---|---|
| [sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) (SwiftOnSecurity), unchanged | `sysmon/sysmonconfig-export.xml` | Creative Commons Attribution 4.0, `licenses/CC-BY-4.0.txt` |
| [sysmon-modular](https://github.com/olafhartong/sysmon-modular) (Olaf Hartong and contributors) | `sysmon/sysmonconfig-modular.xml` | MIT, `licenses/MIT-sysmon-modular.txt` |

## Fetched while the app runs, not shipped

* The public lists: the Tor Project's exit list, Spamhaus DROP, FireHOL Level 1, abuse.ch Feodo Tracker and SSLBL, iptoasn.com.
  They come from their publishers and stay under their terms. Read those before you use the app as a paid service.
* Splunk attack_data (github.com/splunk/attack_data, Apache 2.0): Setup > Test data lets an admin download it. Only its file list
  ships (`lookups/aeth_attack_manifest.csv`).

Splunk's Boss of the SOC v3 data (CC0) was used during development and is not shipped. Rule sets of others under the GPL, or
without a licence, were left out.

Splunk, Okta, Microsoft, Sentinel, MITRE ATT&CK, Panther, Jira and the other names belong to their owners. Naming them here does
not mean that they made, checked or support this project.
