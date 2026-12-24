# Changelog

Newest first. "Do once" lines are steps an admin has to take after installing that version.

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
