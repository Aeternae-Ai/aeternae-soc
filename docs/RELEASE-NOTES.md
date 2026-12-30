# Release notes: Aeternae SOC Community Edition 0.11.0 build 193

30 December 2026. What changed, what was worked on, what was tested and what was not. The [changelog](../CHANGELOG.md) has every detail.

**In short.** Build 193 closes security holes. **Install it over any older build**; every older build has them. The detections are the same 7,770 as in build 180. It was
run on one Splunk Enterprise 10.9.0.3 on Linux, a test copy. **It was not run on Windows and not on Splunk 9.0.0**; the last build that was is 180. Try it on a test
server first, and [tell us](https://github.com/Aeternae-Ai/aeternae-soc/issues/new/choose) how it goes, good or bad.

## What changed in build 193

Before the release a second AI model was asked to break the app. What it found was checked against the code and closed. Nobody is known to have used any of it.

* **A log line can no longer say whose alert it is, or how bad.** A field of the right name in a log could put an alert into another client's queue, or lower it.
* **A detection pack is read before it is tried.** A hostile pack could hide a command that writes behind a macro or a saved search. Setup asks Splunk what a search really runs, and tries it only when all of it reads.
* **A link cannot make an admin's Splunk change things unseen.** Splunk Web asks before it runs one of this app's changing commands that came in with a link.
* **A client's own login can do less:** no alerts of its own making, no taking over of a colleague's search or ticket, no audit record under another name.
* **The AI assistant reads a search the way Splunk does,** a task of one client stays with that client's events, and a question to the web is held back when it carries a name out of the alert, an internal address or what looks like a key. It cannot know every name or key.
* **Setup asks for the names of the stored keys, not for the keys,** and an error of a ticket system does not show the key.
* Some 30 sentences in the documents were corrected.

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
| 192 | Setup waits for what it has begun, and says what is undone |
| 193 | This one: security repairs |

## When you upgrade

1. Write a backup: `| aethbackup action=run`.
2. Install the new package over the old one with "Upgrade app" ticked, and restart Splunk.
3. Open Setup and press **Set everything up and check it**.
4. **If you have clients and come from a build before 183:** Setup > Clients, press **Save clients** once, and wait until it says "Saved".
5. **If you installed a pack on a Splunk 10 with build 182:** remove the pack and install it again. Its detections were all parked.
6. **If you installed a pack from somewhere else,** with any older build: remove it and install it again. Only then is it read the new way.
7. **If clients have logins:** look at Triage for alerts that no detection of yours made, and at the audit list for names that do not fit.

Every step, and the way back: [manual, 2.7](install/04-install.md).

## What was tested

### This build, without a Splunk

* The whole test suite, on Linux with Python 3.13 and Node.js 22, and once more on GitHub with Python 3.12 and Node.js 20. No failure.
* The search commands, the inputs, the alert action and the gate start on Python 3.9, 3.11, 3.12, 3.13 and 3.14. The scripts are free of anything Python 3.7 does not know.
* For each security repair there is a check that fails when the repair is taken out; this was tried for 50 of them, one by one.
* Splunk's AppInspect 4.4.1, on the package for Splunkbase and on the app with its detections: 0 errors and 0 failures. Warnings stay.
* Three builds from the same source gave the same five files, byte for byte.
* The commands of all 7,770 detections, with their macros written out: what runs only reads, but for five that look something up again (`map`) and one that keeps a list of its own (`outputlookup`), as Splunk's library made them.

### Attacked, and by whom

A second AI model (Astra, in ChatGPT's Codex) that had not written the code read it on 30 December as an attacker would, without a Splunk: four times for holes, then twice against the repairs. It gave 13 findings, then
18, and four last looks at the finished code gave six more, and a seventh that a try on Splunk refuted
(that `map` could run text out of a field: in some thirty ways Splunk took it as a value each time). Each was checked in the code, and checking them turned up eleven more; what turns on Splunk itself was tried on the test copy; all were repaired or, in two cases, corrected in the documents. This is no certificate: it was one day's work by a machine and one more that checked it. Nobody from outside has
tested the app. If you find a hole, please tell us [privately](../SECURITY.md).

### This build, on a Splunk

One Splunk Enterprise 10.9.0.3 on Linux: a test copy that holds public practice data. Splunk's own command `splunk install app ... -update 1` put the package over build 192 and
the test builds of 193, and Splunk was started again.

* All 7,770 detections were given to Splunk's parser and held against the new rules. The 5,344 that are switched on all pass. 188 do not, and all of them are switched off: they call macros,
  data models or lists that this Splunk does not have.
* Log lines that name a client, a title, a severity and an endless number of hits, as text and as JSON with a key `index`: the alerts got the client of the index, and the severity and title of the search.
* A client login made for this: it saw its own alerts only; took one, added a note, opened a ticket for it and closed it, on the page. What it may not do was tried through the gate's address, also with single permissions taken away, and refused each time.
* A pack made to be hostile (a command behind a macro, behind a saved search, in a subsearch, one of this app's own, a lookup that asks the DNS): each was parked with its reason, nothing of it ran, and its two honest detections went live.
* The four packs that come with the app, installed again: as many detections live and parked as before (47 and 1, 162 and 0, 36 and 0, 39 and 3).
* The AI's search tool, with a stand-in for the model on the same machine that asked for forbidden and for allowed searches, for an admin and for a task of one client.
* Links with this app's commands in them: Splunk Web asks first.
* All 15 pages: no script error, no failed search, the legal line on each.
* A first install of the package for Splunkbase, after the app's folder had been taken away (the records in Splunk's store were still the old ones). The guided run fetched the detections from GitHub, checked and
  installed them: 7,770 detections, 516 searches, and Splunk accepts all 509 that should run there. Finish setup, and the pages open.

### An earlier build, and not repeated on this one

| What | Build | Where |
|---|---|---|
| Every control of Setup pressed, all 12 search commands, the app's own 17 saved searches | 191 | Splunk 10.9.0.3, Linux |
| Setup with slow, lost and refused answers; clients made, removed, and the page closed half way | 192 | the same |
| Mute, exclusion, and a detection switched off and on again | 191 | the same |
| The AI assistant, with Anthropic as the provider | 191 | the same |
| Detections on real attack data: 64 of the detection searches over Splunk's Boss of the SOC v3 set (2,030,269 events); two that fired were run with their alert action and put seven alerts into the queue | 190 | the same |
| A first install on an empty Splunk through the REST port, and with the files as GitHub serves them | 189 | the same |
| A first install on an empty Splunk through Splunk's own page, recorded (the picture on the front page) | 188 | the same |
| The test suite on Windows, without a Splunk: 40 of 43 entries passed, 3 could not run there | 183 and 184 | Windows |
| Everyday use | up to 180 | Splunk 9.0.0, Windows |
| Jira Cloud, e-mail, webhook and tickets inside Splunk, against the real thing | up to 180 | the same |
| A client login on Splunk 9.0.0 | 0.10.15 | the same |

## What was not tested

* **A Splunk on Windows, and Splunk 9.0.0,** with any build after 180. Only the test suite ran on Windows, with builds 183 and 184.
* **Any other version of Splunk.** Only 9.0.0 and 10.9.0.3 were ever tried.
* **A first install of this build on an empty Splunk, and its installation through Splunk's own page.** Build 188 was installed on an empty Splunk through that page, build 189 through the REST port.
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
* What the app does not see: an alert of your own whose search ends in `| table *`, and lookups of an add-on that run a program ([SECURITY.md](../SECURITY.md), "Known limits").

## The files

| File | For whom |
|---|---|
| `aeternae-soc-community-0.11.0-build193.tgz` | **The complete app. Take this one** |
| `aeternae-soc-community-0.11.0-build193-without-detections.tar.gz` | The app as it goes to Splunkbase. Setup fetches the detections |
| `aeternae-soc-community-0.11.0-build193-detections.tar.gz` | Those detections, for a Splunk that cannot reach GitHub |
| `aeternae-soc-community-0.11.0-build193-without-tests.tar.gz` | The app with its detections, without their test events |
| `aeternae-soc-community-0.11.0-build193-tests.tar.gz` | The test events alone, for whoever works on detections |
| `aeternae-sysmon-0.11.0.zip` | Scripts that install Microsoft's Sysmon with a fitting configuration |
| `Aeternae-SOC-Installation-and-Setup-Manual-0.11.0-build193.pdf` | The [manual](install/README.md) as a book |
| `Aeternae-SOC-Application-Atlas-0.11.0-build193.pdf` | The [atlas](atlas/README.md) as a book: architecture, every search, function, setting and file |
| `aeternae-soc.skill` and five more | The same knowledge for an AI assistant ([which is which](README.md#skills-the-same-knowledge-for-an-ai-assistant)) |
| `SHA256SUMS.txt` | The checksum of each file above |

The package for Splunkbase and the detections lie also in [aeternae-soc-without-tests](https://github.com/Aeternae-Ai/aeternae-soc-without-tests), from where Setup
fetches them, and the test events in [aeternae-soc-test-events](https://github.com/Aeternae-Ai/aeternae-soc-test-events). They are the same files. The checksums of the five app files:

| File | SHA-256 |
|---|---|
| `...-build193.tgz` | `c253e010b3a63e8dba7bb6ba3061c56d4c3d48cb036902cc82bb3600b928f029` |
| `...-build193-without-detections.tar.gz` | `3cde6783c59cd63987d92512936cb7299c74a3cd4724ea5155ff1c801c03b561` |
| `...-build193-detections.tar.gz` | `b50e2ce69a61d25760f28685722db4caabfcd8cc3e7111f953d6a5e970df4c9d` |
| `...-build193-without-tests.tar.gz` | `35422814bcd24076ffaf34c220e3303a1966cb8ad7eb1b9fd85659f11330de4d` |
| `...-build193-tests.tar.gz` | `92191e606e520285adf17ed8bd411371247a0b24b5bf6f7637705e5e6750eb2f` |

---

Aeternae SOC. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. Free software under the
GNU General Public License, version 3 (`GPL-3.0-only`), with the additional terms in [LICENSING.md](../LICENSING.md), without any warranty. When you pass it on: the licence, the names
and the notices stay, the source goes along, and you say what you changed.
