# Installing, updating, measuring and tuning packs

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

**Contents.** A.7 Installing, updating, switching off, removing; Installing a pack step by step; What is checked; Why a detection is parked, and what to do; Trying the parked ones again; Schedule and load; Updating; Your own version of a pack that came with the app; Switching off and removing; Packs that come with the app; A.8 After installing; Where the detections show up; The first days: measure; Making it quiet without making it blind; Sharing a pack

### A.7 Installing, updating, switching off, removing

Everything here happens in **Setup > Detection packs**. The section has three parts:

```text
 +------------------------------------------------------------------------------------+
 | Detection packs                                                                    |
 |  Built-in pack | Detections | Live | Waiting | Parked | Licence      1. what came  |
 |  ...                                                                    with it    |
 |------------------------------------------------------------------------------------|
 | Packs you installed                                                  2. this part  |
 |  Pack | Version | Licence | Detections      | State |                              |
 |  ...  | 1.0.0   | CC0-1.0 | 3 live 0 parked | on    | [Switch off] [Remove]        |
 |                                                                                    |
 |  Packs that come with the app                                                      |
 |  Pack | Version | Licence | Detections | [Look at it]      [Install all packs]     |
 |                                                                                    |
 |  Install a pack from a file   [ choose file ]                                      |
 |------------------------------------------------------------------------------------|
 | Your own alerts                                                      3. see part B |
 +------------------------------------------------------------------------------------+
```

The table **Built-in pack** counts the detections that came with the app, by the rule set they are from. **Live** runs now. **Waiting** is ready and
starts when Setup finds its logs, or when Splunk's Common Information Model add-on is installed. **Parked** does not run; the Detections page says
why. Above it stands the box **Detections**: when the app came without them, its button fetches them, and the shelf of packs with them (Setup, 3.10).

#### Installing a pack step by step

1. **Get the file.** From a colleague, from your own work, or from the shelf **Packs that come with the app**: there press **Look at it**.
2. **Read the preview** (table below). Nothing is installed yet.
3. **Press Install this pack.** Your browser now works through the list, four detections at a time. Leave the page open until it says "Installed". A
   pack with some hundred detections takes minutes, because each one is run over 24 hours of your logs.
4. **Read the answer.** It stands above the list: how many detections are live, in how many hourly searches, and how many are parked.
5. **Look at the parked ones**: click the number.

| Line in the preview | What to look for |
|---|---|
| Name and version, description | Is it what you expected? |
| **Made by**, **Licence** | Do you trust the author? May you use it? |
| **Detections** | How many. |
| **Reads** | Do you have these logs? For a source of the pack's own it says what it looks for. |
| **Test events** | How many detections bring tests. This line is missing when none does. |
| **Will be parked** | Detections with a mistake in the file. Click to see which and why. |

While the line says "Checking ...", nothing is changed yet. If you close the page later than that, open it again and look into the list. Is the pack
there? Press **Remove** and install it again. Is it not there? See
"could not schedule a search" in A.9.

#### What is checked

```text
 for each detection the file is right about:

 [1] Does Splunk accept the search? ........ no --> "Splunk does not accept the search: ..."
      | yes
 [2] Run over one second of the year 1970,
     where there are no logs. Any row? ..... yes --> "It finds something even where
      | no                                            there is no data ..."
 [3] Run over the last 24 hours.
     More than 10 rows? .................... yes --> "Too noisy here: more than 10
      | no                                            results in the last 24 hours ..."
 [4] Its own tests, if it has any.
     Every one as marked? ................... no --> "Fails its own test: ..."
      | yes
      v
    LIVE
```

Splunk stops check 2 after 30 seconds, check 3 after 45 and check 4 after 30, and judges the search by what it had found until then. When a try
fails after 25 seconds or more without a verdict from Splunk, this one detection is parked as "Too slow here: ...". When more than a few of a
pack come out that way (more than 2, and more than one in twenty), that says more about this Splunk than about them, and the pack stops: "Not
installed: Splunk answered too slowly for ... of ... detections: it is busy or failing right now. Nothing was changed. Try again in a minute."

A Splunk that is busy, starting or silent gives no verdict, and nothing is parked for it. The page asks three times. Then the pack stops: "Not installed:
Splunk could not check "...": ... Nothing was changed. Try again in a minute."

Check 3 has one weak side. A detection that counts, such as "30 failed logons", is run over a whole day here, but later over one hour at a time. In a
day it reaches 30 much more easily. So such a detection can be called noisy although it would be quiet. If that happens, count per hour in the search:

```spl
EventCode=4625 | `aeth_client` | bin _time span=1h
| stats count as failures by _time aeth_client dest src | where failures >= 30
```

#### Why a detection is parked, and what to do

| Reason on the page | What it means | What to do |
|---|---|---|
| one of the messages about the file | The file is wrong about this detection. | Correct the file. All messages are in A.9. |
| has a placeholder that has to be filled in first (...) | Its author left a blank for you, such as `__your_index__` or `<insert your ...>`. The search would run and never find anything. Three in MITRE CAR and one in the Okta pack are like that. | Make a pack of your own with a copy of the detection, and fill in the blank. |
| Splunk does not accept the search: ... | A typing mistake, an unknown command, or a macro or lookup that this Splunk does not have. | Paste the search into the search page; Splunk marks the place. If it is a lookup of an add-on, install the add-on. |
| It fails when run: ... | The search is well-formed, but breaks when it runs. | As above. |
| It finds something even where there is no data, so it would alert every hour. | Mostly a `stats count` without `by`: it returns a row with 0. Or a `makeresults`, a lookup as the start of the search, or a search that sets its own time. | Count `by aeth_client dest` (or whatever the alert is about), or leave `stats` out. `\| where count>0` alone passes the check, but the alert then names no computer. Take the time out of the search. |
| It fails on real data: ... | It breaks only when there are events. | Run it over the last 24 hours in the search page. |
| Too noisy here: more than 10 results in the last 24 hours. ... | On your logs it would bury the queue. | Run it, look at what it finds, and add exceptions for what is normal here (A.8). Or try again on a quieter day. |
| Fails its own test: ... | The search does not find what its author says it finds. | Is the test wrong, or the search? Correct one of them. In somebody else's pack: tell the author. |
| Its own test could not be run: ... | Splunk returned an error for the test. | Shorter test events; check the first part of the search. |
| Too slow here: after ... seconds its try had given no result (...). ... | The try failed after 25 seconds or more, without a verdict from Splunk. | Try the parked ones again when Splunk has less to do, or narrow its search in the pack file, then update the pack. |

#### Trying the parked ones again

Reasons pass: a noisy day is over, a lookup is installed, a source has been found.

* A pack that came with the app: press **Try the parked ones again** on the shelf, then **Install ... again and try every detection**.
* A pack from a file: choose the same file again and press the same button.

This tries *every* detection anew, not only the parked ones. One that was live can be parked now, if it has become noisy.

#### Schedule and load

The live detections are grouped by their source, up to 15 in one search. The searches are called `AETHP <pack id> 001 - <source>`, `002`, and so on;
those of detections without a source end in `(own searches)`.

| | |
|---|---|
| When | Every hour, at a minute that is worked out from the search's name, so that the packs do not all start together. Splunk may start it up to 10 minutes later when it is busy. |
| Which logs | From 65 to 5 minutes before the run. The five minutes give late events time to arrive. An event that arrives later than that is not seen. |
| As whom | As Splunk itself. No user has to be signed in. |

| Pack | Detections | Hourly searches when all are live |
|---|---|---|
| Okta customer detections | 48 | 4 |
| MITRE Cyber Analytics Repository | 42 | 3 |
| Panther analysis rules | 162 | 12 |
| Microsoft Sentinel rules | 36 | 4 |

How long they really take on your machine shows this search, after a day:

```spl
index=_internal sourcetype=scheduler savedsearch_name="AETHP*" earliest=-24h
| stats count as runs count(eval(status!="success")) as not_ok
        avg(run_time) as average max(run_time) as longest by savedsearch_name
| eval average=round(average,1), longest=round(longest,1) | sort - longest
```

#### Updating

A file with the same `id` updates the pack. The button says **Update from 1.0.0 to 1.1.0**; with the same version,
**Install 1.0.0 again and try every detection**. For a file the page does not ask which version is newer: with an old file you go back to the old version.

Every detection of the new file is tried first. Then the installed version is taken out, and then the new one is written. When Splunk stops answering
during the tries, the installed version stays as it is.

```text
 kept                                      made anew
 -----------------------------------       -----------------------------------------------
 the ids of the detections                 the searches
 rules you switched off                    the list of detections, live and parked
 mutes and exclusions                      the pack's own source macros (aeth_pk_...)
 alerts in the queue                       the state: a pack that was off is ON afterwards
```

* A detection that is not in the new file is gone. Its open alerts stay.
* When one of the app's own packs has a new version after an upgrade, the shelf shows **Look at the update**. When the installed one is newer, it shows **Look at this older version**.

#### Your own version of a pack that came with the app

You may want to change a threshold in one of them. Do not keep the pack's `id` for that: the button "Set everything up and check it" in
**Setup > Data** installs the app's own version of some packs, and would replace yours as soon as its version is the higher one. Instead:

1. Copy the file. The packs of the app lie in `appserver/static/packs/` inside the app's folder.
2. Give the copy a new `id` and `name`, change what you want, and write your change into `description`.
3. Install your copy, and press **Switch off** for the original. Do not remove it: the same button would install it again. When an upgrade of the app
   brought a new version of the original, that button also updates it, and an updated pack is on: switch it off once more.

#### Switching off and removing

| | **Switch off** | **Remove** |
|---|---|---|
| Hourly searches | stay, but do not run | are deleted |
| List of detections, own macros | stay | are deleted |
| Switches, mutes, exclusions for its rules | stay | stay; they count again if you install the pack again |
| Alerts in the queue | stay | stay |
| Undo | **Switch on** | install the file again |

**Remove** asks for a second click within six seconds. Both buttons read the list of installed packs first. When it cannot be read, or the pack is not in it any more, nothing is changed and the page says so.

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Preview: choose a file
    Preview --> On: Install this pack
    On --> Off: Switch off
    Off --> On: Switch on, or update
    On --> [*]: Remove
    Off --> [*]: Remove
```

#### Packs that come with the app

They lie on the shelf and do nothing until they are installed. "Set everything up and check it" installs the two marked with a star.
**Install all packs** installs every one that is missing or installed in an older version, one after another, and fetches the detections first when the app came without them. A newer installed one stays: "Left as they are,
because the installed version is newer: ...". At the end it says "Installed 4 packs: ... detections live, ... parked." and names each pack that could not be installed, with the reason; press it again for those.

| Pack | What it finds | Needs | Good to know |
|---|---|---|---|
| Okta customer detections * (Apache 2.0, 48) | Abuse of Okta: admin console, weakened MFA, API tokens, stolen sessions, new identity providers | Okta System Log as `OktaIM2:log` or `okta:im2:log`. The app can fetch it itself: **Setup > Data**, "Okta System Log". | By Okta. 12 of them are meant for hunting and have severity low. "Device Enrolled with Non-Standard Hostname" holds a gap for the pattern of your own computer names: fill it in, in a copy, or switch the rule off. |
| Panther analysis rules * (Apache 2.0, 162) | AWS (115), Okta (25) and GitHub (22): changed rights, new keys, logging switched off, things made public | AWS CloudTrail, Okta System Log or the GitHub audit log. One of them is enough. | Turned into Splunk searches by machine. Each detection carries Panther's own test events and is installed only when it matches exactly the right ones. |
| MITRE Cyber Analytics Repository (Apache 2.0, 42) | Attacker behaviour on Windows | Sysmon | For hunting. All have severity low. Expect that several are parked as too noisy. |
| Microsoft Sentinel rules for Entra ID, Microsoft 365 and Azure (MIT, 36) | Changes in Entra ID: conditional access, roles, guests, access between tenants | Entra ID audit log (30 of them), sign-in log (1), Azure activity log (5) | **Drafts**, turned into Splunk searches by machine. Splunk accepts them; nothing more is known. Compare their field names with your events before you trust one. |


### A.8 After installing

#### Where the detections show up

| Place | What you see there |
|---|---|
| **Setup > Detection packs** | Each pack: version, how many live and parked, on or off. |
| **Detect > Detections**, last table: "Detections from packs you installed" | Every detection of every pack: what it looks for, severity, ATT&CK, live or parked, why, and its search. The numbers at the top of that page count only the app's own detections. |
| **Triage queue** | The alerts. The title begins with the name of the pack. |
| **Detect > Tuning** | Switches, mutes and exclusions, also those for pack detections. |
| `Settings > Searches, reports, and alerts` | The hourly searches, `AETHP ...`. Look, but do not edit them: the next update writes them anew. |

**Engine health** counts the searches of your installed packs with the app's own (how many are switched on, their runs, failures and run times). **ATT&CK coverage** counts the detections that came with the app, not those of your packs. For your packs alone use the searches below.

#### The first days: measure

How many alerts did each detection of a pack open, and how did they end?

```spl
| inputlookup aeth_alerts | search rule_id="pack:example_first_pack:*"
| stats count as alerts sum(hits) as hits
        count(eval(status="closed_fp")) as false_positive
        count(eval(status="closed_tp")) as true_positive by rule_id
| sort - alerts
```

Did its searches run, and did Splunk skip any?

```spl
index=_internal sourcetype=scheduler savedsearch_name="AETHP example_first_pack*" earliest=-24h
| stats count latest(_time) as last by savedsearch_name status
| eval last=strftime(last,"%Y-%m-%d %H:%M")
```

What would one detection have found in the last seven days? Copy its search from the Detections page and run it, then look at what the findings have
in common:

```spl
`aeth_ls_windows_process_creation` Image="*\\Users\\Public\\*" earliest=-7d
| stats count dc(host) as computers latest(_time) as last by Image ParentImage
| sort - count
```

#### Making it quiet without making it blind

Take the smallest step that helps. From small to large:

```text
 one computer or user is known    --> on the alert: "Mute for this entity"      30 days
 to do this
 one harmless program, path or    --> Tuning: "Add an exclusion"                until undone
 account, wherever it runs
 the rule is wrong for one        --> on the alert: "Switch rule off",          until undone
 client, or for this site             "Applies to"
 the rule itself is too broad     --> change the search in the pack,            for good
                                      add a test, new version
 the whole pack is not for you    --> "Switch off" in Setup                     until undone
```

| Step | Good to know |
|---|---|
| **Mute for this entity** | Holds for exactly this entity, as it stands on the alert, for 30 days. |
| **Add an exclusion** (on the Tuning page) | Needs the rule id, for example `pack:example_first_pack:failed_logon_burst`, one or two fields with their values, and a reason. A `*` stands for anything. A value needs at least 3 characters, and all values together at least 8 that are not `*`. The fields are those of the *result row*: after `stats ... by dest src` there is no field `Image` any more. |
| **Switch rule off** | Asks for a reason. With clients it also asks "Only ACME Corp" or "All clients". |
| Changing the pack | Is the only step that others profit from when you share the pack. |

Exclusions by hand on the Tuning page are for people with a SOC role. The page counts how many rows each exclusion has removed. One that removed
nothing in months can go.

#### Sharing a pack

1. Take out what belongs to your house: real computer names, user names, addresses, index names, customer names. Look into the `tests`, the `NOT ...`
   parts and the descriptions. A list of exceptions tells a stranger what you do not watch.
2. Check the licences (A.6): every detection that is not yours keeps its author, link and licence.
3. Set a licence for your own work. Without one nobody may use it. `CC0-1.0` gives everything away; `DRL-1.1` asks for the author's name; `Apache-2.0`
   is common for code.
4. Raise the version, run `pack check`, install it once on a Splunk that is not yours, and look at what is parked there.
5. Give away the file. That is all there is to it: no signature, no registration.

> **Installing somebody else's pack.** The app refuses searches that change, send or start something. But a pack can still flood you, or stay silent
> where it should not. Read the searches before you install a pack of unknown origin, as you would read a script.
