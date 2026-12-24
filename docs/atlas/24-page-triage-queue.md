[Contents](README.md) | [Back: Page: Telemetry](23-page-telemetry.md) | [Next: Saved searches and schedules](25-saved-searches-and-schedules.md)

## Page: Triage queue

`aeternae_threat_hunting/default/data/ui/views/aeth_triage.xml`, 2 searches.


### Queue activity (7 days)

*Line 33. Chart. Time: -7d@d to now*

**What it shows.** Everything that happened to alerts per day: opened, updated, closed, noted, sent to a ticket, by people, by the AI and by the app. A tower of updates is one rule that hits again and again.

**How it works.** The audit trail (macro `aeth_audit_idx`, source type aeth:audit), narrowed by `aethmine` to the reader's clients. The same search as Work on the queue on the Command center, but with the events of the machine. Ten actions, the rest is OTHER.

```spl
`aeth_audit_idx` sourcetype=aeth:audit | aethmine | eval action=replace(replace(replace(action,"^ai_chat_","AI chat: "),"^ai_","AI "),"_"," ") | timechart span=1d count by action
```


### Open alerts by rule

*Line 43. Table*

**What it shows.** Which detections fill the queue right now? A rule with many open alerts is best worked as one block: decide once, then close or tune. A click filters the queue by it.

**How it works.** The open alerts of the queue (`aeth_my_alerts`), counted by rule, with the highest severity and all hits. The most severe rules come first. No limit on rows.

```spl
| `aeth_my_alerts` | search status IN ("new","triage","in_progress","escalated") | stats count as alerts sum(hits) as hits max(severity_rank) as rank by rule | eval severity=case(rank=4,"critical",rank=3,"high",rank=2,"medium",true(),"low") | sort - rank - alerts | rename rule as Rule severity as Severity alerts as Alerts hits as Hits | table Rule Severity Alerts Hits
```

---

[Contents](README.md) | [Back: Page: Telemetry](23-page-telemetry.md) | [Next: Saved searches and schedules](25-saved-searches-and-schedules.md)

Aeternae SOC Community Edition, version 0.11.0 build 176. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
