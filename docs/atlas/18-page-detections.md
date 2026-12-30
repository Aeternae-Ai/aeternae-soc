[Contents](README.md) | [Back: Page: Data sources](17-page-data-sources.md) | [Next: Page: Engine health](19-page-engine-health.md)

## Page: Detections

`aeternae_threat_hunting/default/data/ui/views/aeth_detections.xml`, 10 searches.


### Why it runs or not (choices of the filter)

*Line 37. Fills a filter*

**What it shows.** Fills the filter with the reasons that really occur in this Splunk, and how many detections each has. The biggest group comes first.

**How it works.** Counts the catalogue (`aeth_detections_now`) by reason code and turns the code into words with the macro `aeth_reason_text`. The label is for the eye; the code is what the table is filtered with. It loads the catalogue once more, beside the shared base and the table.

```spl
| `aeth_detections_now` | stats count by reason | `aeth_reason_text` | eval label=why." (".count.")" | sort - count
```


### Shared base: detections by state and reason

*Line 48. Shared by several panels*

**What it shows.** The one count behind the five numbers and the table of reasons at the top of the page.

**How it works.** `aeth_detections_now` gives every detection of the lookup `aeth_detections`, with those counted as running whose log source Setup has switched on (it reads the macros by REST). `aeth_rule_state_text` turns that into live, waiting or parked, and `aeth_reason_text` says why. The result is a small table that the other panels only add up.

```spl
| `aeth_detections_now` | `aeth_rule_state_text` | `aeth_reason_text` | stats count by state why reason
```


### Detections in the app

*Line 53. One number. Goes on from "Shared base: detections by state and reason"*

**What it shows.** How many detections the app holds, running or not. The number changes only with a new version of the app. Installed packs are not in it.

**How it works.** Continues the shared base and adds up its counts. The count beside it keeps one row, so that an empty catalogue reads 0.

```spl
| stats count as rows sum(count) as n | eval n=coalesce(n,0) | fields n
```


### Live

*Line 59. One number. Goes on from "Shared base: detections by state and reason"*

**What it shows.** How many detections run in this Splunk right now. It is always drawn in red, as the main number, not as a warning. If it falls, a log source has been switched off.

**How it works.** Continues the shared base: the sum over the rows with `state="live"`. An analyst's switch (Triage or Tuning page) does not change it: the catalogue does not know about it. The count beside it keeps one row, so that an empty catalogue reads 0.

```spl
| stats count as rows sum(eval(if(state="live",count,0))) as n | eval n=coalesce(n,0) | fields n
```


### Waiting for data

*Line 66. One number. Goes on from "Shared base: detections by state and reason"*

**What it shows.** How many detections are ready and start by themselves as soon as Setup finds their log source. A high number is normal where you do not have those products.

**How it works.** Continues the shared base: the sum over the rows with `state="waiting for data"`, the reason code `ready_when_source_on`. The count beside it keeps one row, so that an empty catalogue reads 0.

```spl
| stats count as rows sum(eval(if(state="waiting for data",count,0))) as n | eval n=coalesce(n,0) | fields n
```


### Waiting for the CIM add-on

*Line 72. One number. Goes on from "Shared base: detections by state and reason"*

**What it shows.** How many detections need Splunk's Common Information Model add-on. Without the add-on the number is normal. It falls to 0 when the add-on is installed and Setup has switched these searches on.

**How it works.** Continues the shared base: the sum over the rows with `state="waiting for the CIM add-on"`, the reason code `ready_when_cim_on`. The macro `aeth_detections_now` counts them as live as soon as one of the hourly packs over the data models is on. The count beside it keeps one row, so that an empty catalogue reads 0.

```spl
| stats count as rows sum(eval(if(state="waiting for the CIM add-on",count,0))) as n | eval n=coalesce(n,0) | fields n
```


### Parked

*Line 78. One number. Goes on from "Shared base: detections by state and reason"*

**What it shows.** How many detections do not run, whatever data arrives. They need a change to the detection or to the app. The table below says why.

**How it works.** Continues the shared base: the sum over the rows with `state="parked"`, which is every detection that is neither live nor ready. The count beside it keeps one row, so that an empty catalogue reads 0.

```spl
| stats count as rows sum(eval(if(state="parked",count,0))) as n | eval n=coalesce(n,0) | fields n
```


### Why the others are not running

*Line 87. Table. Goes on from "Shared base: detections by state and reason"*

**What it shows.** Why does a detection not run: no data, a missing field, a failed test, too much noise? The biggest group comes first. Click a line to see those detections in the list below.

**How it works.** Continues the shared base without the live ones. The column `reason` holds the code the filter needs; the option `fields` hides it from the reader, and a click passes it on as a token.

```spl
| where state!="live" | sort - count | rename state as State, why as Why, count as Detections | table State Why Detections reason
```


### All detections

*Line 100. Table*

**What it shows.** The catalogue itself: what each detection looks for, whether it runs and, if not, why. A detection with many hits in the tests may be noisy at your place too. Click a row to read its description and its search.

**How it works.** Loads the catalogue and applies the boxes. The line `where in(...)` lets only values pass that the page offers, so an invented value in the page's address gives an empty table. The text box looks in title, technique, log source and rule ID, with wildcards on both sides. Live detections come first, the severest first within each state, then the titles from A to Z: the plus before `title` says so, because Splunk carries a minus onto the fields written after it. `sort 0` lifts Splunk's limit of 10,000 rows. The hits come from the test machine, not from this Splunk.

```spl
| `aeth_detections_now` | fillnull value="none" severity | eval logsource=replace(replace(trim(logsource,"/"),"/+","/"),",",", ") | search source=$src|s$ enabled=$state|s$ severity=$sev|s$ reason=$reason|s$
| where in($src|s$, "*", "sigma", "escu", "aeth", "hayabusa", "mdecrevoisier", "lolrmm", "loldrivers", "model") AND in($state|s$, "*", "1", "0") AND in($sev|s$, "*", "critical", "high", "medium", "low")
| search title=$q|s$ OR mitre=$q|s$ OR logsource=$q|s$ OR macro=$q|s$ OR rule_id=$q|s$
| eval sev_rank=case(severity="critical",4,severity="high",3,severity="medium",2,true(),1)
| sort 0 - enabled - sev_rank + title
| `aeth_rule_state_text` | `aeth_reason_text` | `aeth_source_text`
| eval why=if(state="live","",why), mitre=replace(mitre,",",", "), local_hits=if(local_hits="-1","not tried",local_hits), bots_hits=if(bots_hits="-1","not tried",bots_hits)
| rename title as Detection, from as From, severity as Severity, mitre as "ATT&CK", state as State, why as Why, local_hits as "Hits in tests", bots_hits as "Hits in BOTS v3", logsource as "Log source"
| fields Detection From Severity "ATT&CK" State Why "Hits in tests" "Hits in BOTS v3" "Log source" rule_id
```


### Detections from packs you installed

*Line 126. Table. Time: -1m to now*

**What it shows.** Which detections came with packs, do they run, and what do they look for? Parked ones say why, for example because a test on this Splunk failed.

**How it works.** Reads the KV collection `aeth_pack_rules`, which the pack installer in Setup writes. Only admin and power may read it, so others see an empty table. The one-minute time range has no meaning: a collection has no event time. The texts of pack authors are shown as they are.

```spl
| inputlookup aeth_pack_rules | eval state=if(state="live","live","parked"), why=if(state="live","",reason), mitre=replace(mitre,",",", "), description=if(coalesce(description,"")="","The author gave no description.",description) | sort 0 pack_name title | rename pack_name as Pack, title as Detection, severity as Severity, mitre as "ATT&CK", state as State, why as Why, description as "What it looks for", spl as Search | table Pack Detection "What it looks for" Severity "ATT&CK" State Why Search
```

---

[Contents](README.md) | [Back: Page: Data sources](17-page-data-sources.md) | [Next: Page: Engine health](19-page-engine-health.md)

Aeternae SOC Community Edition, version 0.11.0 build 192. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
