[Contents](README.md) | [Back: Page: Command center](16-page-command-center.md) | [Next: Page: Detections](18-page-detections.md)

## Page: Data sources

`aeternae_threat_hunting/default/data/ui/views/aeth_sources.xml`, 7 searches.


### Shared base: the log sources as this Splunk stands

*Line 18. Shared by several panels*

**What it shows.** The one list behind the numbers and the table of this page: every kind of log the detections can read, whether it is switched on, and how many detections hang on it.

**How it works.** `aeth_sources_now` reads the lookup `aeth_sources` and fetches the search macros of the app by REST. A source is on when its macro no longer points at `aeth_ls_unavailable`, a search for an index that does not exist. Reading macros needs the right to do so: without it the shipped definition is used, and the page shows the state of the package.

```spl
| `aeth_sources_now`
```


### Sources switched on

*Line 20. One number. Goes on from "Shared base: the log sources as this Splunk stands"*

**What it shows.** How many kinds of log the detections can really read here. It rises when Setup finds a log and switches its source on.

**How it works.** Continues the shared base and counts the rows with `on="yes"`. On means that the macro names an index, not that data came in today.

```spl
| stats count(eval(on="yes")) as n
```


### Sources not switched on

*Line 21. One number. Goes on from "Shared base: the log sources as this Splunk stands"*

**What it shows.** For how many kinds of log no data was found here. A high number is normal: nobody has all these products.

**How it works.** Continues the shared base and counts the rows with `on="no"`.

```spl
| stats count(eval(on="no")) as n
```


### Live detections

*Line 22. One number. Goes on from "Shared base: the log sources as this Splunk stands"*

**What it shows.** How many detections run on the sources that are switched on.

**How it works.** Continues the shared base: the sum of `live`, which is the sound detections of a source that is on. `count as rows` is there so that `stats` returns a row even when no source is listed (a bare `sum` returns none, and the tile stayed blank); `coalesce` then makes it 0. It can differ from the number on the Detections page, which counts the catalogue rule by rule.

```spl
| stats count as rows sum(live) as n | eval n=coalesce(n,0) | fields n
```


### Waiting for data

*Line 23. One number. Goes on from "Shared base: the log sources as this Splunk stands"*

**What it shows.** How many detections would start if their log were connected. Sort the table below by Waiting to see which log would bring the most.

**How it works.** Continues the shared base: the sum of `waiting`, the sound detections of sources that are off. `count as rows` keeps one row when no source is listed, so that the tile shows 0 rather than nothing.

```spl
| stats count as rows sum(waiting) as n | eval n=coalesce(n,0) | fields n
```


### Sources

*Line 30. Table. Goes on from "Shared base: the log sources as this Splunk stands"*

**What it shows.** Which log feeds how many detections, and where does this Splunk look for it? Use it to decide which log to connect next, and to check that a source reads the right index.

**How it works.** Continues the shared base. The names of sources from Splunk Security Content begin with escu; they are written out for the reader. Sources that are on come first, then those with the most detections, then the names from A to Z: the plus before `source` says so, because Splunk carries a minus onto the fields written after it. `sort 0` lifts the limit of 10,000 rows. A click hands the macro's name to the text box of the Detections page, which then lists the detections that read this source.

```spl
| eval source=if(like(source,"escu %"),substr(source,6)." (Splunk Security Content)",source), source=replace(source,"_"," ") | sort 0 - on - live - waiting + source | rename source as Source, on as "Switched on", live as Live, waiting as Waiting, parked as Parked, points_to as "Reads", macro as Macro | table Source "Switched on" Live Waiting Parked Reads Macro
```


### What this Splunk received (24 hours)

*Line 42. Table*

**What it shows.** Which logs came in during the last day, whether the app knows them or not? A log here that no source reads is unused: the scan in Setup offers the source that fits.

**How it works.** `tstats` over all indexes the reader may search, by index and source type, with the time of the newest event. The internal indexes are not in it, because `index=*` leaves out names that begin with an underscore. On a very large Splunk the many combinations take time.

```spl
| tstats count latest(_time) as last where index=* earliest=-24h by index sourcetype | eval last_event=strftime(last,"%m-%d %H:%M") | sort - count | rename index as Index, sourcetype as Sourcetype, count as Events, last_event as "Last seen" | table Index Sourcetype Events "Last seen"
```

---

[Contents](README.md) | [Back: Page: Command center](16-page-command-center.md) | [Next: Page: Detections](18-page-detections.md)

Aeternae SOC Community Edition, version 0.11.0 build 191. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
