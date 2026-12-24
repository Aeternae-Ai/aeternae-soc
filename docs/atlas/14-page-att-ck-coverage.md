[Contents](README.md) | [Back: Splunk searches](13-splunk-searches.md) | [Next: Page: BOTS v3 lab](15-page-bots-v3-lab.md)

## Page: ATT&CK coverage

`aeternae_threat_hunting/default/data/ui/views/aeth_attack.xml`, 9 searches.


### Shared base: every Windows technique with its detections

*Line 23. Shared by several panels*

**What it shows.** The one calculation behind all numbers of this page: for every ATT&CK technique for Windows, how many detections are live, how many wait and how many exist. A technique counts as live with a single live detection. That is coverage on paper, not proof that an attack would be found.

**How it works.** `aeth_detections_now` is the catalogue as this Splunk stands: lookup `aeth_detections` joined with the macros by REST. Techniques are split, and sub-techniques count for their parent. `append` adds every Windows technique of the lookup `aeth_attack`, so gaps show up with zero; the second `stats` folds both lists. The macro `aeth_rule_state_text` gives the state. The catalogue is a large file, so it is loaded once here and shared.

```spl
| `aeth_detections_now` | where isnotnull(mitre) AND mitre!="" | `aeth_rule_state_text` | fields rule_id mitre state | makemv delim="," mitre | mvexpand mitre | eval technique=mvindex(split(mitre,"."),0) | stats dc(rule_id) as rules dc(eval(if(state="live",rule_id,null()))) as live dc(eval(if(like(state,"waiting%"),rule_id,null()))) as waiting by technique | append [| inputlookup aeth_attack where is_sub="0" | search platforms="*Windows*" | fields technique] | stats max(rules) as rules max(live) as live max(waiting) as waiting by technique | fillnull value=0 rules live waiting | lookup aeth_attack technique OUTPUT technique_name tactic tactic_order platforms | where isnotnull(tactic) AND like(platforms,"%Windows%") | eval state=case(live>0,"live",waiting>0,"waiting",rules>0,"parked",true(),"none")
```


### Coverage

*Line 25. One number. Goes on from "Shared base: every Windows technique with its detections"*

**What it shows.** For what share of the Windows techniques in ATT&CK does at least one detection run here? It rises when Setup switches on more log sources. One live detection is enough for a technique to count, so read it as a map, not as a guarantee.

**How it works.** Continues the shared base: techniques with state live, divided by all of them. `if(t>0, ...)` guards against dividing by zero and shows N/A.

```spl
| stats count as t count(eval(state="live")) as n | eval p=if(t>0,round(100*n/t)."%","N/A") | fields p
```


### Live detection

*Line 26. One number. Goes on from "Shared base: every Windows technique with its detections"*

**What it shows.** How many techniques have at least one detection that runs in this Splunk. It is the number behind the percentage beside it.

**How it works.** Continues the shared base and counts its rows with `state="live"`. No search of its own runs.

```spl
| stats count(eval(state="live")) as n
```


### Only waiting

*Line 27. One number. Goes on from "Shared base: every Windows technique with its detections"*

**What it shows.** How many techniques could be covered as soon as data arrives: they have a detection that waits for a log source or for the CIM add-on, and none that runs. This is the cheapest way to better coverage: connect the log.

**How it works.** Continues the shared base and counts the rows with `state="waiting"`. The base puts both kinds of waiting together (`like(state,"waiting%")`).

```spl
| stats count(eval(state="waiting")) as n
```


### Only parked

*Line 28. One number. Goes on from "Shared base: every Windows technique with its detections"*

**What it shows.** How many techniques have detections, but none that runs or waits. They are parked: they failed their checks, were too noisy or need something the app does not know. Data alone does not help here.

**How it works.** Continues the shared base and counts the rows with `state="parked"`: detections exist, but neither a live nor a waiting one.

```spl
| stats count(eval(state="parked")) as n
```


### No detection

*Line 29. One number. Goes on from "Shared base: every Windows technique with its detections"*

**What it shows.** How many Windows techniques have no detection in the app at all. These are the real gaps. Look at them when you decide which rule to write next.

**How it works.** Continues the shared base and counts the rows with `state="none"`. These rows exist only because the base appends every technique of the lookup `aeth_attack`.

```spl
| stats count(eval(state="none")) as n
```


### Techniques by tactic

*Line 35. Chart. Goes on from "Shared base: every Windows technique with its detections"*

**What it shows.** In which phase of an attack are you blind? Each bar is a tactic, in the order of an attack. A bar with little red says where a new log or a new rule helps most.

**How it works.** Continues the shared base: one `sum(eval(if(...)))` per state, grouped by tactic. `tactic_order` sorts the bars and is then removed. A technique that belongs to several tactics counts only for its first one, the column `tactic` of the lookup.

```spl
| stats sum(eval(if(state="live",1,0))) as live sum(eval(if(state="waiting",1,0))) as "only waiting" sum(eval(if(state="parked",1,0))) as "only parked" sum(eval(if(state="none",1,0))) as "no detection" by tactic tactic_order | sort tactic_order | fields - tactic_order
```


### Alerts by technique (30 days)

*Line 43. Table. Time: -30d@d to now*

**What it shows.** Which techniques really fired in the last month? Compare it with the coverage: a technique at the top is either under attack or badly tuned. A click opens its alerts.

**How it works.** Reads the audit trail (macro `aeth_audit_idx`: index aeth_audit and the clients' own evidence indexes), one event per created alert. `aethmine fields=mitre` adds the techniques of the alert and drops alerts the reader may not see. An alert with two techniques counts for both.

```spl
`aeth_audit_idx` sourcetype=aeth:audit action=created | aethmine fields=mitre | where mitre!="" | makemv delim="," mitre | mvexpand mitre | stats dc(alert_id) as alerts by mitre | lookup aeth_attack technique AS mitre OUTPUT technique_name tactic | sort - alerts | rename mitre as Technique, technique_name as Name, tactic as Tactic, alerts as Alerts | table Technique Name Tactic Alerts
```


### All techniques

*Line 53. Table. Goes on from "Shared base: every Windows technique with its detections"*

**What it shows.** The full list behind the charts, to look up one technique or filter by state. A click opens the detections for it.

**How it works.** Continues the shared base. The state box is compared with `search`, because it may be *. The text box is turned into a `like` pattern, with * as a wildcard: name and tactic match anywhere in the text, but a technique ID must match from start to end. So T1059 finds one technique, and T105* finds several.

```spl
| search state=$state|s$ | eval _pattern=replace(lower($q|s$),"[*]","%") | where like(lower(technique),_pattern) OR like(lower(technique_name),"%"._pattern."%") OR like(lower(tactic),"%"._pattern."%") | sort tactic_order technique | rename tactic as Tactic, technique as Technique, technique_name as Name, state as State, live as Live, waiting as Waiting, rules as "All detections" | table Tactic Technique Name State Live Waiting "All detections"
```

---

[Contents](README.md) | [Back: Splunk searches](13-splunk-searches.md) | [Next: Page: BOTS v3 lab](15-page-bots-v3-lab.md)

Aeternae SOC Community Edition, version 0.11.0 build 175. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
