# Detection packs

Aeternae SOC, by Aeternae Research. AETERNAE is a service mark of Ashley Perez and Joshua Ragland (USPTO application
serial no. 99917733). The name, logo and attribution stay in every copy: BRANDING.md, LICENSING.md.

Setup > Detection packs is where what the app detects with is looked after. This file says what is there today and how a pack file looks.

## 1. There today (0.11.0)

**Built-in packs.** The table counts the detection catalogue (`lookups/aeth_detections.csv`) by where each detection
comes from: Sigma, Splunk Security Content, Hayabusa, LOLRMM, LOLDrivers, mdecrevoisier's Windows rules and the
Aeternae originals. "Live" runs now. "Waiting" is ready and runs as soon as Setup > Data finds and switches on the log
source it reads (or, for some, once Splunk's Common Information Model add-on is installed). "Parked" does not run; the
Detections page says why for each one.

**Packs you installed.** A pack is one `.json` file. Choose it under "Install a pack from a file", read what it brings, press
Install. Nothing restarts and the app is not rebuilt. What happens:

1. The file is checked as a whole: `aeth_pack`, id, name, version, licence, sources, every detection. A pack without
   a licence is refused. A detection the file itself gets wrong is parked, it does not stop the pack.
2. Every detection is tried on this Splunk: it must parse, it must find nothing in a second of 1970 (no data), and it
   may find at most 10 results in the last 24 hours. What fails, or takes too long, is parked with the reason (click "N parked").
   A Splunk that is busy or does not answer stops the install instead, and nothing is changed. An installed version is taken out only after all were tried.
3. A search may use the commands that read, and no others (since build 193; list below). Before it is tried, Splunk's own parser writes out every macro and
   every saved search in it, and what comes out is held against the list as well. So a command that deletes, writes, sends or starts something does not get in
   by another name, and neither does a command of this app or of an add-on. `dnslookup` is refused too: it asks the network.
4. The detections go into the KV collection `aeth_pack_rules`, the pack into `aeth_packs`.
5. The live ones are grouped by log source, 15 to a search, into hourly scheduled searches named
   `AETHP <pack id> <nn> - <source>` (`(own searches)` for detections that bring their whole search). They use the alert action the shipped detections use (`aeth_queue`), so the
   per-rule switch, tuning, muting, tickets, the AI and client labelling apply to them.
6. A source of the pack's own becomes the macro `aeth_pk_<pack id>_<source>`, defined as `index=* (<find>)`. Point it
   somewhere narrower in Settings > Advanced search > Search macros if you know where that data lives.

**Update:** install a newer file with the same id. Rule ids stay the same, so switches and tunings are kept.
**Switch off / on:** disables or enables the pack's searches. **Remove:** takes the searches, detections and the
pack's own macros away; alerts it opened stay in the queue. An upgrade of the app touches none of this.
The Detections page lists pack detections in their own table at the bottom.

**Your own alerts.** One search of yours, added in a form: see the app's Setup page. Use a pack when you have more
than a handful, want them versioned, or want to hand them to someone else.

## 2. The pack file

```json
{
  "aeth_pack": 1,
  "id": "my_rules",
  "name": "My rules",
  "version": "1.0.0",
  "author": "You",
  "license": "Apache-2.0",
  "homepage": "https://example.org/my-rules",
  "description": "What this pack is for.",
  "sources": {
    "okta":    { "label": "Okta System Log", "find": "sourcetype=\"OktaIM2:log\"" },
    "process": { "label": "Windows process creation", "uses": "aeth_ls_windows_process_creation" }
  },
  "detections": [
    { "id": "api_token_created", "title": "Okta API token created", "severity": "medium", "mitre": ["T1098"],
      "source": "okta", "search": "eventType=\"system.api_token.create\"",
      "description": "...", "reference": "https://...", "falsepositives": "..." },
    { "id": "whoami_as_system", "title": "whoami run as SYSTEM", "severity": "low", "mitre": ["T1033"],
      "source": "process", "search": "Image=\"*\\\\whoami.exe\" User=\"*SYSTEM*\"" },
    { "id": "many_errors", "title": "Many errors from one host", "severity": "low",
      "search": "index=main error | stats count by host | where count > 500" }
  ]
}
```

| Field | Rule |
|---|---|
| `id` | lower-case letters, digits, `_`; 3 to 31 characters. It is part of every rule id (`pack:<id>:<detection id>`), so never change it between versions. |
| `name` | letters, digits, spaces and `_ . , ( ) & + -`; 3 to 80 characters. Shown in front of every alert title. |
| `license` | required. |
| `sources.<key>.uses` | one of the app's own source macros (`aeth_ls_...`, `aeth_escu_src_...`; the list is on the Data sources page). The pack then lights up when Setup > Data finds that source. |
| `sources.<key>.find` | or: what selects the events (`sourcetype="..."`), without `|`, backticks or brackets. |
| `detections[].source` | a key of `sources`; the search is then only what comes after the source. Without a source the search is complete and starts with `index=`, a macro or `|`. |
| `detections[].severity` | `critical`, `high`, `medium` or `low`. |
| `detections[].mitre` | technique ids, a list or comma separated. Optional. |

**The commands a search of a pack may use:**

```text
search where eval stats eventstats streamstats timechart chart table fields head tail sort dedup rename rex regex
spath top rare lookup inputlookup tstats mstats metadata fieldsummary bin bucket transaction mvexpand mvcombine makemv
fillnull filldown convert iplocation makeresults join append appendcols appendpipe union foreach addtotals
addcoltotals datamodel from eventcount replace reverse xmlkv xpath extract kv multikv strcat format return cluster
rangemap untable xyseries nomv fieldformat typer tags highlight uniq accum autoregress delta trendline predict
anomalies anomalousvalue anomalydetection outlier associate multisearch correlate contingency erex addinfo gauge
geostats timewrap selfjoin set diff fromjson tojson
```

**Making packs on the build machine** (`pipeline/`):

```
python3 -m aeth_pipeline pack sigma FOLDER --id my_sigma --name "My Sigma rules" --license "DRL-1.1" --out my_sigma.aethpack.json
python3 -m aeth_pipeline pack okta  okta-customer-detections/ --out okta_customer.aethpack.json
python3 -m aeth_pipeline pack car   mitre-car/ --out mitre_car.aethpack.json
python3 -m aeth_pipeline pack check *.aethpack.json
```

`pack sigma` runs any folder of Sigma rules through the converter the shipped catalogue went through and leaves out
rules the app already ships (same Sigma id). `pack check` makes the checks of step 1 and 3 above offline, but for what a macro or a saved search holds: that only
Splunk can say, and Setup asks it.

**Packs in the `packs/` folder of the source** (made 22 December 2026; each keeps its own licence):

| File | From | Licence | Detections | Reads |
|---|---|---|---|---|
| `okta_customer.aethpack.json` | github.com/okta/customer-detections | Apache-2.0 | 48 (36 detections, 12 hunts as low) | Okta System Log |
| `mitre_car.aethpack.json` | github.com/mitre-attack/car | Apache-2.0 | 42 | Sysmon |
| `panther_analysis.aethpack.json` | github.com/panther-labs/panther-analysis | Apache-2.0 | 162, each with Panther's own test events | AWS CloudTrail, Okta, GitHub audit |
| `sentinel_cloud.aethpack.json` | github.com/Azure/Azure-Sentinel | MIT | 36 drafts | Entra ID audit and sign-in, Office 365, Azure activity |


**The two packs a language model converted** (OpenAI, through the app's own `| aethai action=profile`):

* *Panther.* 179 rules for AWS CloudTrail, Okta and GitHub were given to the model as Python with Panther's own test
  events. It declined 8 (they need Panther enrichment, IOC lists or state between events), 3 answers broke the output
  rules, 2 have test events too long to run. 166 were installed on a Splunk 9.0.0: 163 matched exactly the events
  Panther says they should and none it says they should not; 3 failed and were taken out. Rules with a Panther
  Threshold got `| stats count by <dedup fields> | where count >= N` added; the test covers the part before it.
* *Sentinel.* 94 scheduled rules of the Entra ID, Microsoft 365 and Azure Activity solutions. 31 were left out before
  the model saw them (several tables, watchlists, UEBA, time series), it declined 24 (mostly baselines over 13 or 14
  days) and 3 answers broke the rules. 36 are in the pack. **They are drafts:** Splunk accepts all 36, nothing more
  is known. Their field names assume the JSON that Azure Monitor exports (`properties.targetResources{}...`); check
  them against your own events before trusting one.

**Tests inside a pack (0.10.17 build 134).** A detection may carry `"tests": [{"name": "...", "expect": true,
"event": { ... }}]`, 1 to 12 of them, each event the log event as JSON. The install runs the events through the part
of the search that looks at one event (everything before the first stage that counts, groups or cuts) and parks the
detection unless it matches exactly the events marked `true`. Events over about 5,000 characters are cut by Splunk's
`spath`, so keep them shorter.

**Proven on real Okta data (22 December 2026).** With an Okta Integrator org collected by the app's own collector, all
107 Okta detections ran without an error: this pack's 48, Panther's 26, and the 33 Sigma and ESCU ones the app
ships. 14 found something in the first hours of the org, including its first API token (three rule sets caught it)
and an admin role assignment. One Panther rule matched every event and was taken out (it needs an org-specific
marker). The field names the conversions assumed (`eventType`, `outcome.result`, `target{}.displayName`,
`actor.alternateId`, `debugContext.debugData.*`) are the ones real events have.

The Okta pack was converted from Okta's System Log filters (`eventType eq "..." and target.displayName co "..."`) into
Splunk terms over the JSON fields (`target{}.displayName="*...*"`). Rule sets
under the GPL and rule sets without a licence are not part of this repository.

**First run.** In the list of packs that come with the app (`appserver/static/packs/index.json`) a pack marked
`"first_run": true` is installed by Setup's "Set everything up and check it". Today: Okta and Panther. MITRE CAR
(hunting analytics over live Sysmon) and the Sentinel drafts are left for you to choose.

**Not built yet.** Packs that bring lookups or dashboards. Signed packs. A published list of packs that Setup can
install from. Pack detections in the ATT&CK coverage page and in the counts at the
top of the Detections page.

