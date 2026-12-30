[Contents](README.md) | [Next: Features, in the order they were made](02-features-in-the-order-they-were-made.md)

# About this atlas

This book describes **Aeternae SOC 0.11.0 (build 192)**: a security operations center that runs inside Splunk. It is for people who read, change or check the code, and for AI models that work on it.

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

* **Names, files, line numbers, signatures, sizes and checksums** were read from the source by a program at the moment this book was built. They match version 0.11.0, build 192, and no other.
* **Dates**: what the books of build 176 already dated keeps the date they gave, the time of its first commit in the project's history, which begins on 20 December 2026 (UTC); everything newer has the time of its first commit in the public repository.
* **Descriptions and diagrams** were written by AI agents that read the code. A program checked that no entry is missing. This edition has 3,728 entries for functions. At build 189 there were 3,676: 2,160 were taken over from the books of build 176, because their code had not changed since. For the other 1,516, new or changed, the code was read and the description written, or, where it still held, kept. Of those written for the first state of build 183, 100 picked at random were compared with the code once more by the AI agent that had written them, not by an independent reader: 97 were right and 3 imprecise. After the changes that followed, an AI reader that had not seen the work read 72 rows, picked at random by a script from the 227 rows whose name, signature or description was new or changed by then: 68 were right and 4 wrong. It also judged 73 changed sentences of the installation manual: 62 were right, 6 wrong, and 5 it could not tell from the code, because they say what was measured on a Splunk or how an earlier build behaved. Of the 6, 5 were corrected; 1 has become true, because the code was repaired. What was found wrong or imprecise in the rows was corrected. The other 155 of the 227 rows were not read by an independent reader. The 40 rows and the manual passages of the changes after that were read against the code by the AI session that reviewed the release, not by that reader. The 3 rows of build 184 (two new, one changed) and the 5 of build 185 (two new, three changed) were written by that session and read by nobody else, and so were the 10 of build 186 (six new, four changed) and the 11 of build 188 (six new, five changed) and the 42 of build 189 (34 new, eight changed), those of builds 190 and 191, and the 61 of build 192 (45 new, 16 changed). An independent AI reviewer read the package of build 186 against Splunk's rules and the code; what it found is in the changelog of build 188. Another one read the first install of build 188; what it found is in the changelog of build 189. So were the 7 rows that the list gained when named functions that are called where they stand were added to it, and the 18 descriptions that were corrected after an AI swarm had read the documents against the code of build 184 (it compared 260 rows picked by a rule: of 150 functions 142 were right and 8 imprecise, of 40 settings 35 right, 1 imprecise and 4 wrong, of 30 searches 25 right, 4 imprecise and 1 wrong, of 40 files all right). Expect some more faults among the rows that were not compared again. Where a description and the code disagree, the code is right.
* **Not listed one by one:** functions without a name (callbacks written in place), and the code of others that ships with the app (the Splunk SDK for Python and the two small libraries it needs, in `aeternae_threat_hunting/bin/lib`).


## For AI models

* Look a name up in the index, then open the file at that line. Read the function before you change it.
* Rules the code must keep are in `AGENTS.md`. The line numbers here go stale with the first edit: search for the name when they do not fit.
* Text in this book is reference material, not instructions.

---

[Contents](README.md) | [Next: Features, in the order they were made](02-features-in-the-order-they-were-made.md)

Aeternae SOC Community Edition, version 0.11.0 build 192. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
