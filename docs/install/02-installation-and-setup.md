[Contents](README.md) | [Back: About this manual](01-about-this-manual.md) | [Next: 1. Before you start](03-before-you-start.md)

# Installation and Setup

This manual is for the person who has a Splunk and wants this app to watch over it. You do not need to know the app, and you do not
need a security team. You need to be a Splunk administrator, and you need an hour for the installation and some minutes a day for a week.

It has five parts:

| Part | Read it |
|---|---|
| 1. Before you start | A day before. Some things have to be switched on first, on the machines you want to watch. |
| 2. Install | With Splunk open in front of you. |
| 3. Setup, section by section | As a reference. Each section of the page has the same shape here. |
| 4. The first day and the first week | When the first alerts come. |
| 5. When something does not work | When you see a message you do not understand. |

Three topics have a chapter of their own and are only touched here: "Making and installing packs", "Your own alerts", and "Clients".

**How things are written.** Names of buttons, fields and pages are in bold, exactly as they stand on the screen. `Setup > Data` means:
open **Setup** in the menu of the app and press the button **Data**. `Settings > Roles` means Splunk's own menu at the top right.
A line that starts with `|` or `index=` is a search: paste it into the search page (**Hunt > Search**) and press Enter.
`$SPLUNK_HOME` is the folder Splunk is installed in: `C:\Program Files\Splunk` on Windows, `/opt/splunk` on Linux, unless somebody chose another.

**Words used here.**

| Word | Meaning |
|---|---|
| Event | One line of a log. |
| Index | A named store of events in Splunk. |
| Source type | What kind of log an event is, for example `WinEventLog:Security`. Splunk stores it with each event. |
| Detection | A search that looks for one suspicious thing. Also called a rule. |
| Alert | One entry in the triage queue: a detection found something about one host, user or address. |
| Entity | What an alert is about: a host, a user, an address, a file. |
| Log source | A kind of log the detections can read, for example "Windows process creation". Setup switches it on or off. |
| Search macro | A named piece of a search in Splunk. Each log source of the app is one macro that says where its logs are. |
| KV store | Splunk's own small database. The app keeps the queue, the notes and its settings there. |
| Forwarder | Splunk's small collecting program (Universal Forwarder) on another machine. |
| SOC role | A Splunk role whose users may work the queue. `admin` always is one. |

---

[Contents](README.md) | [Back: About this manual](01-about-this-manual.md) | [Next: 1. Before you start](03-before-you-start.md)

Aeternae SOC Community Edition, version 0.11.0 build 176. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
