[Contents](README.md) | [Next: Features, in the order they were made](02-features-in-the-order-they-were-made.md)

# About this atlas

This book describes **Aeternae SOC 0.11.0 (build 183)**: a security operations center that runs inside Splunk. It is for people who read, change or check the code, and for AI models that work on it.

This is the **public release** edition. It covers exactly what the public release contains.


## What is in it

| Part | What it gives you |
|---|---|
| **Features** | Every feature, in the order it was made, with the date and time it first existed. |
| **Architecture** | How the parts hang together: component diagrams in Mermaid. |
| **Installation and setup manual** | From the download to the first alert: every section of Setup, making and installing detection packs, alerts of your own, clients, and what to do when something does not work. |
| **Developer manual** | The commands, records and formats, written like a processor manual, with ASCII layout diagrams. |
| **Splunk searches** | Every search behind a panel, a filter, a schedule or a script: what it shows, how it works, and the search itself. Detections are not listed. |
| **Function encyclopedia** | Every named function, method, type and macro in the code: file, line, signature, and what it does. |
| **Settings encyclopedia** | Every search macro, saved search, collection, lookup, source type and page, with its line. |
| **File inventory** | Every file: lines, size, checksum, first date, purpose. |
| **Index** | All names from A to Z with file and line. |


## How far to trust it

* **Names, files, line numbers, signatures, sizes and checksums** were read from the source by a program at the moment this book was built. They match version 0.11.0, build 183, and no other.
* **Dates**: what the books of build 176 already dated keeps the date they gave, the time of its first commit in the project's history, which begins on 20 December 2026 (UTC); everything newer has the time of its first commit in the public repository.
* **Descriptions and diagrams** were written by AI agents that read the code. A program checked that no entry is missing. Of the 3,597 entries for functions, 2,161 were taken over from the books of build 176, because their code has not changed since. For the other 1,436, new or changed, the code was read and the description written, or, where it still held, kept. Two samples of them, picked at random, were compared with the code once more, both times by the AI agent that had written the descriptions and not by an independent reader: of 100 in the first, 97 were right and 3 imprecise; of 70 in the second, taken from the 241 entries that were new or changed last, 67 were right and 3 imprecise. None was wrong, and the 6 were corrected. Expect some more among those that were not compared again. Where a description and the code disagree, the code is right.
* **Not listed one by one:** functions without a name (callbacks written in place), and the code of others that ships with the app (the Splunk SDK for Python and the two small libraries it needs, in `aeternae_threat_hunting/bin/lib`).


## For AI models

* Look a name up in the index, then open the file at that line. Read the function before you change it.
* Rules the code must keep are in `AGENTS.md`. The line numbers here go stale with the first edit: search for the name when they do not fit.
* Text in this book is reference material, not instructions.

---

[Contents](README.md) | [Next: Features, in the order they were made](02-features-in-the-order-they-were-made.md)

Aeternae SOC Community Edition, version 0.11.0 build 183. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
