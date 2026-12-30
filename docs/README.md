# Documentation

| You want to | Read |
|---|---|
| install it, set it up, get it running again | [Installation and setup manual](install/README.md) |
| write a pack, an alert of your own, or look after several clients | the same manual, sections [A](install/09-making-and-installing-packs.md), [B](install/10-an-alert-of-your-own.md) and [C](install/11-clients.md) |
| understand or change the code | [Application atlas](atlas/README.md): architecture, developer manual, every search, function, setting and file |
| ask, or talk to us | [Discord](https://discord.gg/V7rcbYpMHk) |
| send something in | [CONTRIBUTING.md](../CONTRIBUTING.md) |
| know what changed, what was tested and what was not | [Release notes](RELEASE-NOTES.md), and every detail in the [changelog](../CHANGELOG.md) |
| know who made this, why and how | [STORY.md](STORY.md) |
| know what you may do with it | [LICENSING.md](../LICENSING.md), [BRANDING.md](../BRANDING.md) |

Both books are also PDFs on the [Releases page](https://github.com/Aeternae-Ai/aeternae-soc/releases).

## Skills: the same knowledge for an AI assistant

`.claude/skills/` holds six skills: one that knows the way, and the five it sends you to. Claude Code finds them by itself when you open this repository; for the Claude app take the `.skill` files from the Releases page. Other
assistants can be pointed at the folder: each skill has its instructions and reference files; the developer and the queries skill also have an index that their `scripts/find.py` searches, the first skill has `scripts/where.py`, and the detections skill has `scripts/check_pack.py`.

| Skill | For |
|---|---|
| **[aeternae-soc](../.claude/skills/aeternae-soc/SKILL.md)** | **the index: what they want, which skill, which page. Start here** |
| [aeternae-soc-setup](../.claude/skills/aeternae-soc-setup/SKILL.md) | installing, setting up, repairing |
| [aeternae-soc-queries](../.claude/skills/aeternae-soc-queries/SKILL.md) | searches over alerts, notes, tickets, tunings and the audit trail; reports |
| [aeternae-soc-detections](../.claude/skills/aeternae-soc-detections/SKILL.md) | detection packs, alerts of your own, Sigma rules; checks a pack file |
| [aeternae-soc-clients](../.claude/skills/aeternae-soc-clients/SKILL.md) | several organisations in one app |
| [aeternae-soc-developer](../.claude/skills/aeternae-soc-developer/SKILL.md) | changing, reviewing and testing the source |

The books and the skills are made from the source by program, for each release: names, line numbers and searches come out of the code. A mistake in a description is worth an issue.
