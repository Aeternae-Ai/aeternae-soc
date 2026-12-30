# The pack file, key by key

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

### A.3 The file format

#### Rules for the whole file

| Rule | Value |
|---|---|
| Form | JSON: double quotes around every name and text, a comma between two entries, none after the last one, no comments |
| Encoding | UTF-8 |
| Name | any; `<id>.aethpack.json` is the custom |
| Size | at most 8 MB |
| Detections | 1 to 2,000 |
| Keys the app does not know | ignored. You may keep notes in a key of your own, for example `"note"` |

One wrong thing in the head or in a source stops the whole pack. One wrong thing in a detection parks that detection only.

#### Keys of the pack

| Key | Type | Required | Rule | What it does |
|---|---|---|---|---|
| `aeth_pack` | number | yes | exactly `1` | Marks the file as a pack. |
| `id` | text | yes | 3 to 31 characters: `a-z`, `0-9`, `_`, first a letter | Name for the machine: part of every rule id, of the search names and of the pack's own macros. The same id again means "this is a newer version of that pack". |
| `name` | text | yes | 3 to 80 characters: letters, digits, spaces and `_ . , ( ) & + -`, first a letter or a digit | Shown in the list. Stands in front of every alert title. |
| `version` | text | yes | 1 to 31 characters: letters, digits, `.`, `_`, `-`, first a letter or a digit | Shown in the list. For a file the page only asks whether two versions are the same text. For the packs that come with the app it compares the numbers, part by part, so that an older one does not replace a newer one by itself. |
| `license` | text | yes | not empty; 200 characters are kept | Shown in the list, and with every alert for detections that name no licence of their own. |
| `author` | text | no | 200 characters are kept | "Made by". Used for detections that name no author. |
| `homepage` | text | no | 300 characters are kept | Kept with the pack. No page shows it today. |
| `description` | text | no | 8,000 characters are kept | Shown before the installation and in the list. A line break starts a new paragraph. In the list a long text is folded behind "More about this pack". |
| `sources` | object | no | see below | The logs the detections read. |
| `detections` | list | yes | 1 to 2,000 | The detections. |

#### Keys of a source

`sources` is an object. Each key in it is a short name you make up: 2 to 41 characters, `a-z`, `0-9` and `_`, first a letter.

| Key | Required | Rule | What it does |
|---|---|---|---|
| `label` | no | 200 characters are kept | What people see under "Reads". Without it the short name is shown. |
| `uses` | one of the two | begins with `aeth_ls_` or `aeth_escu_src_`, then `a-z`, `0-9`, `_` | The app's own source macro. |
| `find` | one of the two | 3 to 400 characters, without `\|`, backquote, `[` and `]` | What selects the events. |

When a source has both, `uses` counts and `find` is ignored.

#### Keys of a detection

| Key | Type | Required | Rule | What it does |
|---|---|---|---|---|
| `id` | text | yes | 2 to 81 characters: letters, digits, `_`, `.`, `-`, first a letter or a digit; once per pack | The rule id is `pack:<pack id>:<id>`. Switches, mutes and exclusions hang on it: never change it, and never give an old id to another detection. |
| `title` | text | yes | 3 to 200 characters | The alert's title, after the name of the pack. |
| `severity` | text | yes | `critical`, `high`, `medium` or `low`, in small letters | Severity of the alert. |
| `search` | text | yes | 3 to 20,000 characters; see below | What to look for. |
| `source` | text | no | a short name from `sources` | Which logs to read. Without it the search has to say so itself. |
| `mitre` | list, or text with commas | no | `T1059` or `T1059.001` each | ATT&CK techniques: chips on the alert that lead to the coverage page. |
| `description` | text | no | 8,000 characters are kept | Shown on the alert under "Detection" and on the Detections page. |
| `falsepositives` | text | no | 4,000 characters are kept | Shown as "Known false positives". |
| `reference` | text | no | 4,000 characters are kept | Shown as the link "source" when it begins with `https://`. |
| `author` | text | no | 200 characters are kept; without it the pack's author | Shown on the alert: "by ...". |
| `license` | text | no | 200 characters are kept; without it the pack's licence | Shown on the alert, in brackets. |
| `tests` | list | no | 1 to 12 tests | See A.5. |

A few of these texts deserve care, because an analyst reads them at three in the morning:

* **title**: what happened, not how it is found. "Password logon as root over SSH", not "sshd regex 4".
* **description**: what it means, why it matters, and the first thing to check.
* **falsepositives**: what else looks like this. "Unknown" helps nobody.
* **severity**: `critical` only for something you would get out of bed for.

#### What a search may and must do

| Rule | Why |
|---|---|
| With a `source`, the search is only what comes after the source: `EventCode=4625 user="admin*"`. It must not begin with `\|`. | The app writes the source in front of it. |
| Without a `source`, it is complete and begins with `index=`, a macro in backquotes, `(` or `\|`. | Otherwise Splunk would search nobody knows where. |
| It may use the commands that read, listed below, and no others. What a macro or a saved search in it holds counts as well: Splunk writes them out before the search is tried. | A pack is somebody else's file. It may look, and nothing else. |
| Quotes and square brackets have to pair up. | The search stands between square brackets next to others. |
| It should not set its own time, such as `earliest=-7d`. | The app gives every detection one hour. A time inside the search wins over that, also in the checks of the installation. |
| Every row it returns is a finding. | There is no threshold after it. If one event is not enough, count and add a `where`. |

The commands a search of a pack may use (since build 193; before, it was a list of the forbidden ones):

```text
search where eval stats eventstats streamstats timechart chart table fields head tail sort dedup rename rex regex
spath top rare lookup inputlookup tstats mstats metadata fieldsummary bin bucket transaction mvexpand mvcombine makemv
fillnull filldown convert iplocation makeresults join append appendcols appendpipe union foreach addtotals
addcoltotals datamodel from eventcount replace reverse xmlkv xpath extract kv multikv strcat format return cluster
rangemap untable xyseries nomv fieldformat typer tags highlight uniq accum autoregress delta trendline predict
anomalies anomalousvalue anomalydetection outlier associate multisearch correlate contingency erex addinfo gauge
geostats timewrap selfjoin set diff fromjson tojson
```

A few words are also looked for behind a `|` inside quotes: `delete`, `outputlookup`, `outputcsv`, `collect`, `sendemail`, `sendalert`, `script`, `run`, `dbxquery`, `rest`, `map`,
`loadjob` and their relatives. So `match(Image,"cmd|script")` is refused. Put that word first, `"(script|cmd)"`, and it passes. The lookup `dnslookup` is refused, because it asks the network.

#### Which columns of a result the queue understands

A detection hands over rows. The queue looks for these names in each row. The first one that has a value counts.

| For | Names, in this order |
|---|---|
| the computer | `dest`, `Computer`, `ComputerName`, `host`, `dvc` |
| the user | `user`, `User`, `TargetUserName`, `SubjectUserName`, `Account_Name`, `userIdentity.userName`, `userPrincipalName` |
| the source address | `src`, `src_ip`, `clientip`, `SourceIp`, `IpAddress`, `Source_Network_Address`, `sourceIPAddress`, `ipAddress` |
| the time | `_time`. A row without it counts as "now". |
| the client | `aeth_client`, or else `index`, `host`, `sourcetype` and `splunk_server` |

For packs the entity is always made in the same way: computer, user and source address, those that are there, with ` / ` between them. Rows with the
same rule, entity and client become one alert, and the number of rows is its **Hits**.

* Values such as `-`, `N/A`, `unknown`, `null`, `none`, `NOT_TRANSLATED`, `0.0.0.0` and `::` count as empty.
* When a value has several lines, the first one counts.
* A row with none of these names gets the entity `(none)`. All such rows then land in one alert. So keep at least one of the names after a `stats` or
  `table`: write `by dest user`, or rename: `| rename hostname as dest`.

The alert's summary shows the first six filled columns of the first row. Put what matters most first.

#### What the app makes out of the file

| Out of | The app makes | Where you can see it |
|---|---|---|
| the pack | a record in the KV collection `aeth_packs` | **Setup > Detection packs** |
| each detection | a record in the KV collection `aeth_pack_rules`, live or parked | the Detections page, last table |
| each source with `find` | a macro `aeth_pk_<pack id>_<short name>` | `Settings > Advanced search > Search macros` |
| the live detections | searches `AETHP <pack id> <number> - <source>` | `Settings > Searches, reports, and alerts` |
