# Release notes: Aeternae SOC Community Edition 0.11.0 build 192

30 December 2026. What changed, what was worked on, what was tested and what was not. The [changelog](../CHANGELOG.md) has every detail.

**In short.** Build 192 makes Setup wait for what it has begun and say so when something is left undone. The detections are the same 7,770 as in build 180. It was
run on one Splunk Enterprise 10.9.0.3 on Linux, a test copy. **It was not run on Windows and not on Splunk 9.0.0**; the last build that was is 180. Try it on a test
server first, and [tell us](https://github.com/Aeternae-Ai/aeternae-soc/issues/new/choose) how it goes, good or bad.

## What changed in build 192

All of it is in Setup, but for the tiles.

* **The guided run switches log sources on only after a scan that went well.** It used to go on with what an older scan had found when a new one failed or took long.
* **"Saved" comes last.** Save clients said it while the access lists and the held detections were still being written.
* **Finish setup says what is undone** and waits for what is still being saved. A second press goes on without it.
* **A late answer cannot open the alert queue again.** Changes to who may read the queue run one after the other, and each waits for the one before.
* **The first client is not saved beside an old "Run".** Such a choice, stored while there was no client, would have let the detections that cannot be split mix its logs with the next client's.
* **A switch that stopped half way says how things stand:** done, not finished, or not known.
* **The newest scan counts,** and a source that you switched off by hand while a scan was running stays off.
* **Six tiles show 0 or "no data yet" instead of nothing.**

## What was worked on since build 180

The Releases page offered build 180 until this release. These builds lie between:

| Build | What it was about |
|---|---|
| 181 | What Splunk's AppInspect refused, nine points. Splunk's SDK for Python 2.1.1 in place of 1.7.4 |
| 182 | The app can come without its detections, because virus scanners take their text for the attacks it describes |
| 183 | The first run on a Splunk 10. "Cannot be read" is no longer taken for "empty". Alert rows wait in a file when Splunk's store is away and are filed later. Setup fetches the detections by itself |
| 184 | The shipped permissions name Splunk Cloud's admin role beside `admin` |
| 185 | Splunk looks for updates of the app, as Splunkbase asks. Corrections in the app's own README |
| 186 | The package read against Splunk's written rules for apps |
| 187 | The author line names the Splunkbase account |
| 188 | An independent reading of the package: three lookups are there from the first run on, and the README says more exactly what goes out to the network |
| 189 | The first minutes of a first install: five repairs |
| 190 | Nothing starts on top of the guided run or of Finish setup |
| 191 | A change that stops half way says so. Investigate finds a host's web requests. Two tiles show 0 |
| 192 | This one |

## When you upgrade

1. Write a backup: `| aethbackup action=run`.
2. Install the new package over the old one with "Upgrade app" ticked, and restart Splunk.
3. Open Setup and press **Set everything up and check it**.
4. **If you have clients and come from a build before 183:** Setup > Clients, press **Save clients** once, and wait until it says "Saved".
5. **If you installed a pack on a Splunk 10 with build 182:** remove the pack and install it again. Its detections were all parked.

Every step, and the way back: [manual, 2.7](install/04-install.md).

## What was tested

### This build, without a Splunk

* The whole test suite, on Linux with Python 3.13 and Node.js 22, and once more on GitHub with Python 3.12 and Node.js 20. No failure.
* The search commands, the inputs, the alert action and the gate start on Python 3.9, 3.11, 3.12, 3.13 and 3.14. The scripts are free of anything Python 3.7 does not know.
* For each fault there is a check now that fails on build 191 or with its repair taken out.
* Splunk's AppInspect 4.4.1, nine runs on the package for Splunkbase and two on the app with its detections: 0 errors and 0 failures in every one. Warnings stay: 12 and 13 at most.
* Three builds from the same source gave the same five files, byte for byte.
* A second AI model that had not written the code read it four times. Three times its answer was HOLD; each finding was reproduced, repaired and given a test. The fourth answer was RELEASE.

### This build, on a Splunk

One Splunk Enterprise 10.9.0.3 on Linux: a test copy that holds public practice data. The package was unpacked over build 191 and Splunk was started again.

* The guided run: of 11 lines 9 as built, one for the add-on that is not installed there, and one that counted 16 older runs that were skipped while that machine's disk was full.
* The detections fetched from GitHub with the button, from the address this build names.
* All 15 pages: no script error, no failed search, the legal line on each.
* Clients: the first one with an old "Run" stored, the last one removed, the page closed at the moment it said "Saved". The 123 detections that cannot be split were held and let go as they should be.
* Setup with slow, lost and refused answers: access settings that came 14 seconds late, an access list that was written 40 seconds late, a pack switch and "Work alongside" whose last answer was lost, access lists that were refused.
* Log sources and a pack switched off and on, also while the page was at work.

The checks of clients, access lists and lost answers ran on the package before the last one. After them only the lines changed that remember a source switched off by hand, and these were tried on the final package.

### An earlier build, and not repeated on this one

| What | Build | Where |
|---|---|---|
| Every control of Setup pressed, all 12 search commands, the app's own 17 saved searches | 191 | Splunk 10.9.0.3, Linux |
| An alert from the hit to the end: assigned, noted, sent to a ticket, closed, muted, its detection switched off, and back | 191 | the same |
| The AI assistant, with Anthropic as the provider | 191 | the same |
| Detections on real attack data: 64 of the detection searches over Splunk's Boss of the SOC v3 set (2,030,269 events); two that fired were run with their alert action and put seven alerts into the queue | 190 | the same |
| A first install on an empty Splunk through the REST port, and with the files as GitHub serves them | 189 | the same |
| A first install on an empty Splunk through Splunk's own page, recorded (the picture on the front page) | 188 | the same |
| The test suite on Windows 10, without a Splunk: 40 of 43 entries passed, 3 could not run there | 183 | Windows |
| Everyday use | up to 180 | Splunk 9.0.0, Windows |
| Jira Cloud, e-mail, webhook and tickets inside Splunk, against the real thing | up to 180 | the same |
| One real client login | 0.10.15 | the same |

## What was not tested

* **Windows, and Splunk 9.0.0,** with any build after 180.
* **Any other version of Splunk.** Only 9.0.0 and 10.9.0.3 were ever tried.
* **A first install of this build on an empty Splunk, and its installation through Splunk's own page.** Both were done with builds 188 and 189.
* **A search head cluster, separate indexers and Splunk Free.** Splunk Cloud is not supported: the app installs its detections into its own folders, which Splunk Cloud does not allow.
* **Federated search** against a second Splunk.
* **Most detections against a real attack of their kind.** Splunk's parser reads every one that runs, and our own 446 have test events. How noisy they are on your logs nobody knows: expect to tune in the first week.
* **The 129 detections on Splunk's data models,** on Splunk 10. They need the free Common Information Model add-on, which the test copy does not have.
* **Other ticket systems** (ServiceNow, Zendesk, PagerDuty, GitHub, GitLab and others). They follow their published interfaces and were tried against stand-ins only.
* **Other AI providers on Splunk 10,** and Hudson Rock, the Okta System Log and the lookup services with real keys on this build.
* **Load.** No long run on a busy production Splunk was measured.
* **The upload of this build to Splunkbase.** Its scanner has the last word on the package. The packages are not signed: compare the checksums.

## Known, and not changed in this build

* When the line to Splunk is dead, **Finish setup** goes on waiting and says so: reload the page and look what was saved.
* **Setup > Access, "Keys for analysts", Check** stays at "Checking…" when Splunk never answers. Reload the page.
* An alert about events that are more than 2,000 days old carries its true times, but its evidence and audit lines are stamped with the time of filing ([changelog, build 190](../CHANGELOG.md)).
* The lists under "Known and not changed" of builds 183 and 189 in the changelog still hold, but for one point: in Setup the reads under Access and Users have a
  time limit now (build 192).

## The files

| File | For whom |
|---|---|
| `aeternae-soc-community-0.11.0-build192.tgz` | **The complete app. Take this one** |
| `aeternae-soc-community-0.11.0-build192-without-detections.tar.gz` | The app as it goes to Splunkbase. Setup fetches the detections |
| `aeternae-soc-community-0.11.0-build192-detections.tar.gz` | Those detections, for a Splunk that cannot reach GitHub |
| `aeternae-soc-community-0.11.0-build192-without-tests.tar.gz` | The app with its detections, without their test events |
| `aeternae-soc-community-0.11.0-build192-tests.tar.gz` | The test events alone, for whoever works on detections |
| `aeternae-sysmon-0.11.0.zip` | Scripts that install Microsoft's Sysmon with a fitting configuration |
| `Aeternae-SOC-Installation-and-Setup-Manual-0.11.0-build192.pdf` | The [manual](install/README.md) as a book |
| `Aeternae-SOC-Application-Atlas-0.11.0-build192.pdf` | The [atlas](atlas/README.md) as a book: architecture, every search, function, setting and file |
| `aeternae-soc.skill` and five more | The same knowledge for an AI assistant ([which is which](README.md#skills-the-same-knowledge-for-an-ai-assistant)) |
| `SHA256SUMS.txt` | The checksum of each file above |

The package for Splunkbase and the detections lie also in [aeternae-soc-without-tests](https://github.com/Aeternae-Ai/aeternae-soc-without-tests), from where Setup
fetches them, and the test events in [aeternae-soc-test-events](https://github.com/Aeternae-Ai/aeternae-soc-test-events). They are the same files. The checksums of the five app files:

| File | SHA-256 |
|---|---|
| `...-build192.tgz` | `ba50b6dd49c36f8c7b141aaf571bfb8f5508c285f332bfb3f9c9686305fcabc5` |
| `...-build192-without-detections.tar.gz` | `7a011929b749d33f56346b40eb9f63ff4a8cefb7c34c1144dace9e0616b106ed` |
| `...-build192-detections.tar.gz` | `1c6e464d71f0470bb45abb7cd8262f7598a3b80475367ac8858087e1bb571301` |
| `...-build192-without-tests.tar.gz` | `630fa76b0667b55559da02f20d29c265949aff4b440a9dfaaf89d8db5098d36b` |
| `...-build192-tests.tar.gz` | `f95d6bc8405e1c08600a1d7ab3eff1035d0925a9975ad3ee38e20aa8360b302f` |

---

Aeternae SOC. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. Free software under the
GNU General Public License, version 3 (`GPL-3.0-only`), with the additional terms in [LICENSING.md](../LICENSING.md), without any warranty. When you pass it on: the licence, the names
and the notices stay, the source goes along, and you say what you changed.
