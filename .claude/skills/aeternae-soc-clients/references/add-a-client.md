# What a client is, preparing data, adding one, which event is whose

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

**Contents.** C.1 What a client is, and what it is not; C.2 Preparing the data; C.3 Adding a client; The form; Names the app makes from the client's name; The row in the list; Many clients at once; C.4 How an event gets its client; The client's search macro; Which alerts still go to this site; C.5 The default client; C.6 What can be different per client

### C.1 What a client is, and what it is not

A client is an organisation whose logs you watch. For the app it is a small record: a name, and where that organisation's logs are. From these two
things follows everything else.

```text
                    +------------------------------------------+
                    | CLIENT  ACME Corp       id: acme-corp    |
                    | logs:   index acme_corp                  |
                    +--------------------+---------------------+
                                         |
   +------------------+------------------+------------------+------------------+
   v                  v                  v                  v                  v
 its alerts carry   limits count       mutes and          a search macro     its evidence
 its name, and can  per client: 20     switches can       reads only its     can lie in an
 be filtered by it  here and 15 there  be for it alone    logs: aeth_c_      index of its
                    are not 35                            acme_corp          own
```

| A client is | A client is not |
|---|---|
| a label that every alert, task, ticket and mute carries | a separate installation. All clients share one queue, one set of detections, one app. |
| a rule for which events belong to whom | a wall. What keeps people of one client out of the logs of another is a Splunk role (C.7). |
| an entry you can switch off or remove without losing its history | a login. Users are Splunk's users; a client can exist without any. |

**The default client.** Data that no client claims belongs to your own site. Its alerts carry the name you gave under **Setup > Data**, "Name of this
site", or no name. In the lists it is called **This site**.

**Do you need it?** Only if you watch more than one organisation, and want to keep their alerts, limits or reports apart. Your own organisation needs
no client: it is the default client. Departments of one company can be clients as well, if somebody wants to see their alerts apart.


### C.2 Preparing the data

The best arrangement is one index per client, or several, that nobody else writes into.

| Arrangement | How the app tells clients apart | Good | Not good |
|---|---|---|---|
| **A. Own index**: `acme_corp`, or `acme_win` and `acme_fw` | by the name of the index | Fast and certain. The client's staff can get a login. Each client can have its own retention. | More indexes to look after. |
| **B. Own server**: the client has a Splunk server of its own; indexes there may have the same names as elsewhere | by the name of the server and the index | Their data stays on their machine. | The server name has to be right. |
| **C. Federated**: another Splunk that yours searches through federated search | by the name of the federated index | Nothing is copied. | Written for Splunk's standard federated search, but not yet tried with a second Splunk. |
| **D. Shared index**: everybody writes into `firewall` | by host names or source types | You need not change your inputs. | One new host with an unexpected name, and its alerts go to the wrong place. No login for this client is possible. |

**How logs get into a client's index.** The sender decides. On each of the client's machines, in the forwarder's `inputs.conf`:

```ini
[WinEventLog://Security]
index = acme_corp
disabled = 0
renderXml = false
```

For a firewall that sends syslog, give each client a port or a file of its own and set `index` there.

**Before you start, make a list.** For each client: index names, whether they exist already, Splunk server names if there are several, the Jira
project if you use Jira. For arrangement D also a pattern that fits all of this client's hosts and nobody else's. This search shows what you have:

```spl
| tstats count dc(host) as hosts values(host) as host_names where index=* earliest=-7d
    by index sourcetype splunk_server | sort index
```

Index names: small letters, digits, `_` and `-`. Think twice before you put a client's name into an index name, if one client must not learn who the
others are (C.7).


### C.3 Adding a client

Open **Setup > Clients** and press **+ Add a client**.

#### The form

| Field | What to enter |
|---|---|
| **Client name** | The name people know: `ACME Corp`. At most 60 characters. |
| **Where its logs are** | *its own index on this Splunk*, *indexes on another server*, or *federated index* |
| **Splunk servers** (only for another server) | The value of `splunk_server` for this client's events, for example `idx-acme1`. Several with commas; `*` stands for any characters. |
| **Index names** | For an index on this Splunk the name is made up from the client's name until you type one. Several with commas. |
| **Create this index now** | Ticked when an index named above does not exist yet. The index is made when you save, with Splunk's default size and retention. If your data lies on separate indexers or a cluster, untick this and create the index there. |
| **Keep this client's evidence in its own index** | The alerts' evidence goes to `<first index>_aeth` instead of the common index `aeth_audit`. Starts ticked for an own index on this Splunk. |
| **More settings (optional)** | Host patterns, sourcetype patterns, Jira project key, domains for Hudson Rock, AI alerts per run. All of them can be set later. |

Press **Add**. The client stands in the list, but nothing is written yet: "Added ACME Corp; not saved yet: press Save clients. Saving creates the
indexes acme_corp, acme_corp_aeth on this Splunk, where they are not there yet."

Press **Save clients**. Now the app does six things, one after the other. Keep the page open until it says "Saved":

```text
 1. checks the whole list             a mistake stops the save and is shown above the list
 2. creates the indexes you ticked    an index that is there already is left as it is
 3. writes the client's record        KV collection aeth_clients
 4. writes its search macro           `aeth_c_acme_corp`
 5. rebuilds the map                  the tables the detections look clients up in
 6. brings Setup > Access up to date  who may read the queue and the macros; with the first client
                                      it also holds the detections that cannot be split (C.4)
```

The answer: "Saved: 1 client. 2 indexes are recognised by name. 1 search macro written. Indexes: ACME Corp: created acme_corp, acme_corp_aeth."

> **Do not forget the last step.** The app's sources have to learn the new index. Once logs have arrived in it, open **Setup > Data** and press
> **Scan again**. Sources that found data in an index they do not read yet have the button **Add new index**. Press it, or
> **Switch on everything found**. Without this step the client exists, its logs arrive, and no detection reads them.

#### Names the app makes from the client's name

| From `ACME Corp` | | How |
|---|---|---|
| client id | `acme-corp` | small letters; everything but `a-z`, `0-9`, `_` and `-` becomes `-`; at most 40 characters. If it is taken: `acme-corp-2`. |
| index | `acme_corp` | the id with `_` for `-` |
| evidence index | `acme_corp_aeth` | the first index name with `_aeth` |
| search macro | `` `aeth_c_acme_corp` `` | |
| Splunk role | `aeth_client_acme_corp` | made only when you ask for it (C.7) |

**The id never changes** and is never given to another client, because old alerts carry it. The name can be changed at any time.

#### The row in the list

```text
 +--------------+--------------------------+--------------------+------+--------+----------+
 | ACME Corp    | indexes in this Splunk v | acme_corp          | [x]on| [More] | [Remove] |
 +--------------+--------------------------+--------------------+------+--------+----------+
   id acme-corp    `aeth_c_acme_corp` [Copy]
```

Under **More** are the settings that most clients do not need:

| Field | Meaning | Rules |
|---|---|---|
| **Host patterns** | Only where clients share an index: this client's hosts. | names or patterns with `*`, with commas. Empty: any host |
| **Sourcetype patterns** | The same with source types. | empty: any |
| **Splunk servers** | Only where the client's data is on a server of its own. | empty: any |
| **Evidence index** | Where evidence goes. | It must exist, must not be an index with logs, and must be this client's alone. Empty: `aeth_audit` |
| **Roles that work this client** | Splunk roles whose users see this client in the console. | role names with commas |
| **Jira project key** | This client's tickets go to this project. | 2 to 10 characters: letters, digits, `_`, first a letter. Empty: the site's project |
| **Domains for Hudson Rock** | Stolen credentials of these domains belong to this client. | names like `example.com`; subdomains are included |
| **AI alerts per run** | The most alerts the AI handles for this client in one round. | 1 to 500. Empty: the site's limit |

Host, source type and server patterns apply to **all** indexes of the client. A client cannot have one index for itself and a share of another one:
then give the shared part an index of its own, or define a second client for it.

#### Many clients at once

Open **Paste many** under the list. One client per line; `;` between several values in one field. The fields are name, indexes, hosts, source types,
servers:

```text
name,indexes
ACME Corp,acme_corp
Beta Ltd,beta_win;beta_fw
Gamma GmbH,shared_fw,gamma-*
Delta SA,main,,,idx-delta1;idx-delta2
```

Lines copied from a spreadsheet, with tabs, work too. Press **Add these clients**, read what is said about lines that were left over, then
**Save clients**. No index is created for pasted clients. To give them evidence indexes, fill in **More** on each row.


### C.4 How an event gets its client

```text
 an event, or a row of a result
   index=acme_fw   host=fw-12   sourcetype=cisco:asa   splunk_server=idx1
      |
      v
 [1] Does the row carry a client id already (aeth_client)?  ---- yes --> that client
      | no, or "-"
      v
 [2] Is the index a client's own evidence index?            ---- yes --> that client
      | no              (the shared aeth_audit is nobody's own)
      v
 [3] Does a rule with a server, host or source type fit?    ---- yes --> its client
      |     if several fit, the most exact one wins:
      |       points:  server 8,  host 4,  source type 2,  exact index name 1
      |       a tie:   the longer index pattern, then the lower client id
      | no
      v
 [4] Does a client name this index exactly?                 ---- yes --> that client
      | no
      v
 [5] Does an index pattern with * fit? (the longest wins)   ---- yes --> its client
      | no
      v
     "-"  the default client: this site

 afterwards, in the queue:
     is this client switched off?  ---- yes --> no alert
```

Capital and small letters make no difference. `*` stands for any number of any characters. When two clients have the same pattern, or two patterns are equal in everything, the lower client id gets the event.

This is the order since build 183. Before, another client's pattern with a host, source type or server could take in evidence, and packs gave equal patterns to the higher id. The packs go by the tables that **Save clients** writes, so press it once after the
upgrade; until then they label rows in the old order, while the queue already uses the new one for rows that carry no client.

**Examples.** Four clients: *ACME* has the pattern `acme_*`. *ACME Fund* has the index `acme_fund`. *Gamma* has `shared_fw` with the hosts `gamma-*`.
*Delta* has the pattern `shared_*`.

| Event | Client | Why |
|---|---|---|
| index `acme_win` | ACME | the pattern fits [5] |
| index `acme_fund` | ACME Fund | an exact name wins over a pattern [4] |
| index `shared_fw`, host `gamma-fw1` | Gamma | a rule with a host wins [3] |
| index `shared_fw`, host `other` | Delta | Gamma's rule does not fit; the pattern does [5] |
| index `main` | this site | nobody claims it |

**Look it up yourself.** This shows which client each index of the last day belongs to. Rows with `-` belong to nobody:

```spl
| tstats count where index=* earliest=-24h by index host sourcetype splunk_server
| `aeth_client_tstats` | stats sum(count) as events dc(host) as hosts by aeth_client index
| sort aeth_client index
```

#### The client's search macro

`` `aeth_c_acme_corp` `` stands for "the logs of ACME Corp and nothing else". Use it in searches, dashboards and questions to the AI:

```spl
`aeth_c_acme_corp` EventCode=4625 | stats count by host user
```

It is written from the client list, and it leaves out what the map gives to somebody else:

| Clients | Macro |
|---|---|
| *ACME* with `acme_*`, *ACME Fund* with `acme_fund` | `aeth_c_acme` = `(index="acme_*" NOT (index="acme_fund"))` |
| *Beta* with two indexes | `aeth_c_beta` = `(index="beta_win" OR index="beta_fw")` |
| *Gamma*, a share of an index | `aeth_c_gamma` = `(index="shared_fw" host="gamma-*")` |
| a client on its own server | `((index="main") AND (splunk_server="idx-e*"))` |
| a removed client | an index that does not exist: it finds nothing |

Do not edit these macros by hand. Every save works them all out again.

#### Which alerts still go to this site

A detection that counts loses the index of its events. The detections that came with the app look the client up before they count, so their alerts are
labelled. Three kinds of detection need your attention:

| Detection | What happens | What to do |
|---|---|---|
| Packs and own alerts that count, the packs from the app's shelf included | Without the macro `` `aeth_client` `` their alerts go to this site, and the counts of all clients are added up. | Look for `stats` in the search on the Detections page. In your own packs and alerts: A.4 and B.6. For a pack from the shelf make your own version (A.7). |
| Built-in detections with `join`, `transaction` or `append` (about 120) | They cannot be kept apart. When you save the first client, the app **holds** them: it switches them off, so that they cannot mix clients. If that fails, the line under the clients says so, and Setup > Access says it again whenever you open Setup, until it is done. | **Setup > Access**, "Unsplittable detections": *Hold* or *Run: their alerts go to the site, not to a client*, then **Apply** |
| The same, when the last client is removed | They are switched on again before the page says "Saved". | Nothing. If the page was closed before that, or a write failed, Setup says that they are held with no client left: **Setup > Access**, **Apply**. |


### C.5 The default client

| Question | Answer |
|---|---|
| Whose are alerts from before the first client? | They stay with this site. |
| Does our own organisation need a client? | No. Give the site a name under **Setup > Data**, "Name of this site". Its alerts then read "Our SOC - Many failed VPN logons". |
| Who sees the site's alerts? | Admins and the SOC roles. A client's login never does. |
| How do I filter for them? | In the client picker: **This site (no client)**. |
| Can a mute be for the site only? | Yes. On an alert of the site the choice reads "Only this site". |

An alert that turns up under "This site" although it belongs to a client is the most common sign of a missing rule. C.12 tells you how to find the
reason.


### C.6 What can be different per client

| Setting | Where | For one client | For all |
|---|---|---|---|
| **A detection off** | on the alert, **Switch rule off** | "Applies to: Only ACME Corp" | "All clients" |
| **A mute** for one computer or user, 30 days | on the alert, **Mute for this entity** | the same choice | the same |
| **An exclusion** | **Detect > Tuning**, "Add an exclusion" | choose the client next to the button | All clients |
| **Limits in a detection** ("30 failed logons") | in the detection | the count is per client, the limit is the same for all. For another limit make a copy of the detection that reads `` `aeth_c_<client>` ``, and switch the original off for this client | |
| **The noise governor** | **Setup > Clients**, below the list | It counts per client, and silences a rule only for the client it was too noisy for. | One number for all. 0 means off, and off is the default. |
| **Ticket project** | row > **More**, "Jira project key" | yes, with Jira | the project under **Setup > Tickets** |
| **Evidence index** | row > **More** | yes | `aeth_audit` |
| **How long evidence is kept** | Splunk's settings of that index | yes | 2 years in `aeth_audit` |
| **AI alerts per round** | row > **More** | 1 to 500 | the number under **Setup > AI** |
| **Domains for stolen credentials** | row > **More** | yes | the domains under **Setup > Keys** |
| Ticket system, AI provider, schedule of detections, severity in packs | Setup | no | one for everybody |

What is decided for one client never changes what another one gets. "All clients" is always a choice that somebody makes.

**Good to know about tickets.** A ticket names the client first, and lists only that client's other alerts. If a client's Jira project cannot be read
or is not valid, no ticket is sent at all, rather than one in somebody else's project.

**Good to know about evidence.** The rows that made the alert go to the client's evidence index, and so do the queue's notes "created" and "updated".
What your analysts do afterwards (assign, note, close) is recorded in the common index `aeth_audit`.

**Retention.** Indexes made by Setup have Splunk's defaults. To keep a client's evidence for one year, write into `indexes.conf` on the server where
the index is, and restart Splunk:

```ini
[acme_corp_aeth]
frozenTimePeriodInSecs = 31536000
```

The alerts themselves lie in the KV store and have no time limit. The saved search `AETH Backup - Delete old closed alerts` removes closed ones after
365 days if you switch it on; it does this for all clients alike.
