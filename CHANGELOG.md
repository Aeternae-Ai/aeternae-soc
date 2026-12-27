# Changelog

Newest first. "Do once" lines are steps an admin has to take after installing that version.

## 0.11.0 build 180 in two more files: without the test events, and the test events alone (27 December 2026)

Nothing to install: the app has not changed, and build 180 stays the current version.

* Splunkbase's upload check turned 0.11.0 away with "Malware detected in the uploaded package". The test events of our own detections are command lines of real
  attacks, written out as text, and virus scanners take such text for the attack. The package for Splunkbase leaves them out:
  [aeternae-soc-without-tests](https://github.com/Aeternae-Ai/aeternae-soc-without-tests). They are a download of their own: [aeternae-soc-test-events](https://github.com/Aeternae-Ai/aeternae-soc-test-events).
  Only the lookup `aeth_tests` differs between the two apps, and nothing in the installed app reads it. `README.md`, "The package without the test events".
* Pipeline: `python3 -m aeth_pipeline split [package]` makes both files out of a package, the same bytes every time. The licence goes along with both.

## 0.11.0 build 180: faults found while the code was read line by line (25 December 2026)

Install it over the version you have. There is nothing to do afterwards.

* **Tuning:** an exclusion did not match when the field had several values. Every value is compared now.
* **Packs:** a pack that used one detection id twice listed the parked detection in place of the live one. The live one keeps the id now.
* **Engine health** counts the searches of installed packs too, not only the shipped detections.
* **Setup > AI:** "It may close alerts of severity" showed "Low only" while "Low and medium" was in force, so saving anything there narrowed it. "SOC assistant (general)" as default profile used your own profile when that was
  switched on: these are two choices now.
* **Setup > Tickets:** a ticket system of your own that the ticket command would leave out is refused when you save it, with the reason. One without a label no longer stops the list.
* **Clients:** a note or job entry the AI signed on behalf of a client's user carries that user's name ("asked by").
* AI answers that ran out of room are asked again only when there is more room to give.
* The queue counts a row that sums up several events by its field `aeth_events`; any detection can use it.
* Pipeline: `inventory` writes the field table that `plan` and `build` read.

## 0.11.0: first community release (24 December 2026)

The first version for everyone. What is in it is in `README.md`; what is worth knowing before you rely on it:

* Free software under the GNU General Public License, version 3: `LICENSE`, and `LICENSING.md` in plain words. Every source file carries the notice.
* Developed and tested on one Splunk Enterprise 9.0.0 on Windows. No other Splunk version, no Linux server, no search head cluster
  and no Splunk Free has been tried yet. Reports are the most useful thing you can send.
* Documentation in `docs/`: an installation and setup manual, and an atlas of the code. Six skills for AI assistants in `.claude/skills/`; one is the index of the others.
* 7,770 detections in the catalogue. About 5,300 read Windows event logs and Sysmon, the others wait for Linux, cloud, identity,
  network and web logs and switch themselves on when those arrive. Nobody has measured on your Splunk how noisy they are:
  "Hits here" on the Detections page is empty for that reason. Expect to tune during the first week.
* The Optimizer (Detect > Optimizer) finds what floods a Splunk and stops it with one press, with Undo. Its filters were run on
  one Windows server with English event texts; on others they may match nothing, and then nothing is lost.
* Packs: Okta's own detections, Panther's rules for AWS, Okta and GitHub (each installed only when it matches Panther's test
  events), MITRE CAR, and drafts converted from Microsoft Sentinel.
* Ticket systems run against the real thing: Jira Cloud, e-mail, webhook, and tickets inside Splunk. ServiceNow, Zendesk,
  PagerDuty, GitHub, GitLab and others follow their published interfaces and have been tested against stand-ins only.
* Client logins were tried with one client user. Read "Before you give a client's staff a login" in `README.md` first.
* The search commands start on Python 3.9 to 3.14, so also under Splunk 10.9, which runs apps on Python 3.13.
