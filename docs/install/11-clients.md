[Contents](README.md) | [Back: B. An alert of your own](10-an-alert-of-your-own.md)

## C. Clients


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


### C.7 Giving a client's staff a login

Sometimes a client wants to see its own alerts, or helps to work them. This is possible. It needs care, because the question is not only what the
*app* shows, but also what *Splunk* lets this person search.

> The way described here was tried with a client login on one Splunk 9.0.0 (version 0.10.15) and on one Splunk 10.9.0.3 (build 193), not on more. Test it with a login of your own before you give
> one away.


#### Who may what

| | Works | May | Roles |
|---|---|---|---|
| **Admin** | every client and the site | everything, and **Setup** | `admin` |
| **SOC role** | every client and the site | everything but Setup | the roles under **Setup > Access**; `admin, power` until you change it |
| **Client login** | the clients it is assigned to | what you tick, see below | the client's own role, or a group for this client |
| **Everybody else** | nothing | nothing: the queue is closed to them | for example only `user` |

While no client was ever defined, there is only one site. With the queue locked, as it is on a new installation, working it still takes a SOC role.


#### Two doors, two locks

```text
                          a client's user
                           |            |
        the app's pages    |            |    Splunk's search bar
                           v            v
             +----------------------+  +------------------------------+
             | THE GATE             |  | SPLUNK ROLE                  |
             | (part of the app)    |  | aeth_client_acme_corp        |
             | who are you?         |  | may search:                  |
             | which clients?       |  |   acme_corp                  |
             | may you do this?     |  |   acme_corp_aeth             |
             +----------+-----------+  +--------------+---------------+
                        |                             |
                        v                             v
             alerts, notes, tickets,       the client's logs and evidence,
             tasks of ACME Corp            and no other index
             and of nobody else
```

* **The queue** (alerts, notes, tasks) lies in Splunk's KV store, which knows no rights for single records. So the collections are closed to everybody
  but the SOC roles, and a small program on the server, *the gate*, hands a client's user the records of that client and no others. It asks Splunk who
  is calling and never believes what the page says.
* **The logs** are protected by Splunk itself: a role can be limited to certain indexes.

Both must be right. A client's user who also holds Splunk's role `user` sees only its own alerts in the app, and can still read
**every client's logs** in the search bar, because that role searches every index. `power` is worse: it searches every index too, and it is a SOC role
until you take it out of **Setup > Access**, so its holder works every client's alerts.


#### Before you start

| Check | Where |
|---|---|
| The client has an index of its own, which no other client reads and which your own site does not use under that name either, on any server (never `main`), and no host or source type patterns. A role cannot be limited to a part of an index. | **Setup > Clients** |
| The clients are saved. | same place |
| **Alert queue: Locked to the SOC roles** is ticked, and the line below says "The alert queue is locked to: admin, power." (as long as neither **Save access** nor **Save clients** has written the lists, it also names `sc_admin`, the admin role of Splunk Cloud) | **Setup > Access** |
| Everybody on your own team has one of the **SOC roles**. | same place |
| **Client logins may** has only the ticks you want. | same place |
| "The gate is running." If it says "The gate is not running": restart Splunk once. If it says "Could not check whether the gate is running": do what the end of the line says. | same place, "Check roles and users", **Check** |


#### Step by step

1. **Make a group.** Open **Setup > Users** and press **+ Add a group**.

| Field | Value |
|---|---|
| **Group name** | `ACME staff` |
| **Kind** | *Client team: sees only the clients ticked* |
| **Sees** | tick `ACME Corp`. A client that shares an index cannot be ticked. |
| **May** | what this group may do, see the next table |

   Press **Add group**. The answer: "Saved the group ACME staff (Splunk role aeth_g_acme_staff). Add people to it below." Behind it the app has made
   up to three Splunk roles: `aeth_analyst` (what every client login needs to open the pages, no index), `aeth_client_acme_corp` (this client's
   indexes) and `aeth_g_acme_staff` (the group, which inherits both).

2. **Make the user** in Splunk: `Settings > Users > New User`. Splunk wants a role at once and suggests `user`. Take `aeth_g_acme_staff` instead.
3. **Look at the user** under **Setup > Users**. The column **Sees** has to say `ACME Corp`. If a line says "Also holds user, which searches every
   index: they can read every client's logs from the search bar", press **Leave only the group roles**.
4. **Check** under **Setup > Access**: press **Check** next to "Check roles and users". You want to read: "The gate is running. No client role holds a
   capability that defeats the client split. No client user holds a role that searches every index."
5. **See what they will see.** As admin, open this address in your browser, with the name of your Splunk:

```text
https://splunk.example.test:8000/en-US/splunkd/__raw/services/aeth/gate
        ?op=whoami&as_roles=aeth_g_acme_staff
```

   (one line). It answers with what a holder of this role would get, among others `"group": "external"`, `"ids": ["acme-corp"]` and the list `"may"`.
   With `?c=aeth_alerts&as_roles=aeth_g_acme_staff` you see the alerts themselves. This view can only read.

6. **Sign in as that user** in a private window. Open the Triage queue: only ACME Corp's alerts. Open the search page and try
   `index=* | stats count by index`: only `acme_corp` and `acme_corp_aeth`.
7. **Only now** give the login away.

Without a group it also works: **Setup > Access**, "Role for a client", choose the client, **Create or update the role**, and give the user this role
alone. Then the ticks under "Client logins may" count. Use this for one single person; for more, a group is easier to look after.

Users from LDAP or SAML get their roles from the mapping in Splunk. Map the group's role there; Setup says so when Splunk refuses the change.


#### What a client login may do

| Tick | Allows |
|---|---|
| **change alerts (status, owner, verdict)** | assign, change status and severity, close, reopen |
| **add notes** | write notes. The gate signs them with the user's name. A client login cannot change or delete a note afterwards. |
| **open and update tickets** | escalate to a ticket and refresh it |
| **use the job board** | make and work tasks of their client |
| **use the AI** | ask the AI. This runs on your key and your bill, and sends log lines to your provider. |

A member of several groups may do what these groups allow together. Somebody in no group gets the ticks under **Setup > Access**.

Never possible for a client login, whatever is ticked: opening Setup; making alerts, or changing on one more than its status, owner and severity; linking an alert to a ticket
that the app did not open for it; deleting alerts, tasks or notes; muting; adding exclusions; switching a
detection off or on; seeing alerts of the site or of other clients; seeing the stolen credentials. On the alert they read: "Mutes and rule switches
are set by the SOC team: ask them, with this alert's ID."


#### What the gate does with a request

```mermaid
sequenceDiagram
    participant U as Client user (page)
    participant G as Gate
    participant S as Splunk
    U->>G: give me the alerts
    G->>S: who is this, and which roles?
    S-->>G: name and roles
    G->>S: SOC roles, clients, groups (kept 15 seconds)
    alt SOC role
        G->>S: passes the request on, with the user's own rights
    else works at least one client
        G->>S: the same request, narrowed to these clients
        S-->>G: records
        G-->>U: only this client's alerts
    else works no client
        G-->>U: refused
    end
```

When the gate cannot find out who is asking, or what they work, it refuses. If you take a role away, it stops working within 15 seconds.


#### What a client's user can still see

Be honest with yourself about these. None of them shows another client's logs or alerts, but some show that you have other clients:

| They can see | Where from | What to do |
|---|---|---|
| The names of your indexes, for example `beta_win` | The app's source macros list all indexes they read, and every role that opens the app can read macros. | Choose neutral names, such as `c017_win`, if the names of your clients are confidential. |
| Your own alerts and the pack searches, with name and text | They are saved searches of the app. | No client names in the names or in the searches of alerts and packs. |
| Mutes and exclusions made for **all clients**, with their reasons | They apply to this client as well, so the gate shows them. | No names of other clients in such reasons. |
| Which detections are switched off for everybody, and why | list `aeth_rule_state` | the same |
| Some settings: name of your site, names of your SOC roles, which AI provider you use | collection `aeth_settings`. There are no keys or passwords in it. | Know it. |
| The catalogue of detections: what you look for | the Detections page. The table of installed packs stays empty for them. | Know it. |

What no longer works once the lock is on: reading the client list, and using another client's macro. Splunk tells them that it cannot be found.

The other way round: without an evidence index of its own the client's evidence lies in `aeth_audit`, which the client's role cannot read. The **Evidence** link then opens an empty search for these users. Give the client its own evidence index (C.3) when its staff shall see evidence.


#### An analyst of your own who may see some clients only

For your own people this is simpler. Make a Splunk role for it that is no SOC role and inherits none (`power` is one as shipped), give them that role and no SOC role beside it, and put its name into the
field **Roles that work this client** of each of these clients. The pages then show them these clients only. Whoever holds a SOC role works every client, whatever stands in that field. This field does not limit the search bar: which indexes a role may search is set in Splunk, under `Settings > Roles`.


#### When somebody leaves

1. Take the user out of the group (**Setup > Users**, the small x next to the group's name), or delete the user in Splunk.
2. Assign their open alerts to somebody else.
3. No more users for this client? Delete the group. Its role goes with it. A group is not deleted while a member would be left without any role.


### C.8 Working the queue for many clients

| What you want | How |
|---|---|
| See one client, or several | The client picker above the list: tick, then **Apply**. Nothing ticked means all clients. The choice stays in the address of the page, so you can keep it as a bookmark or send it to a colleague. |
| See who has what | Tick **Group by client**: the alerts stand under the name of their client, with the number of open ones. This site comes first. |
| Take the next one | **Claim next** takes the next alert of the list as it is filtered. |
| Close many at once | Tick them, **Close ticked**, one reason for all. They may belong to different clients; each alert keeps its own client's rules and ticket project. |
| Look into this client's logs | On the alert: **Search this client's data**. It opens the client's macro with the alert's computer. |
| Hunt for one client | Begin the search with `` `aeth_c_acme_corp` ``. |
| Do something for one client only | Every mute and switch asks "Applies to". The client of the alert is chosen already. |
| Make a task | **Create task** on the alert: the task belongs to the same client. The Job board has the same picker. |
| Report to a client | **Service report** shows for each client how much was opened and closed, and how fast. |

**Investigate is not divided by client.** It looks for a name in everything you may search. If two clients have a computer called `DC01`, both appear.
For a clean answer use the client's macro.

**Order of work.** The list is sorted by severity, then by the last hit, not by client. With many clients agree on one of two ways: everybody works
the whole list from the top, or each analyst has clients of their own and keeps the picker on them. In the second way somebody has to look at the
whole list once a day.


### C.9 Changing, archiving, removing


#### The states of a client

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Active: Add, then Save clients
    Active --> Off: untick "on", save
    Off --> Active: tick "on", save
    Active --> Removed: Remove, save
    Off --> Removed: Remove, save
    Removed --> Active: Restore, save
```

| State | Its data | New alerts | Old alerts | Logins |
|---|---|---|---|---|
| **Active** | is recognised as its own | open | stay | work |
| **Off** | is still recognised as its own | none | stay | work |
| **Removed** | is nobody's: it falls to another client whose pattern fits, or to this site | open under the name of whoever gets the data | stay, with the old name | see nothing in the queue, but see below |

So **Off** is right for a pause: a contract on hold, a client in the middle of a move. **Removed** is for good.


#### Changing

| Change | What to know |
|---|---|
| **The name** | Change it in the row, save. Lists show the new name for old alerts too, because they know the client by its id. |
| **Anything, after an outage** | First look whether rows wait to be filed (**Runs held / filed later** on Engine health). Saving the clients then can keep rows out of the queue: "Rows that wait to be filed" in 5.3. |
| **A new index** | Add it to **Indexes**, save, then **Setup > Data**: **Scan again**, **Add new index**. If the client has a role: **Setup > Access**, **Create or update the role** again, or its users cannot search the new index. |
| **From a shared index to one of its own** | Create the index, point the senders to it, add it to the client. The host patterns must go, but as long as the old index is still in the list they are needed. So wait until the old index has no more new events; then change both in one save. |
| **Two clients become one** | Add the indexes of the second to the first and remove the second in the same save. Alerts of the second keep its name. |


#### Archiving: a client leaves you

Do it in this order. The first step matters most: after the client is removed, its logs would open alerts under your own site.

1. **Stop the logs.** Switch off its inputs or forwarders. Wait until nothing arrives: `` `aeth_c_acme_corp` earliest=-1h | stats count `` returns 0.
2. **Finish the open alerts**, and close its tasks.
3. **Give the client what is theirs**, if you agreed on that. Alerts and evidence can be exported from Splunk's search page:

```spl
| inputlookup aeth_alerts | search client_id="acme-corp"
| fields - _key sid dedupe_key drilldown
```

```spl
index=acme_corp_aeth sourcetype=aeth:evidence earliest=0 | table _time alert_id rule result.*
```

4. **Take the logins away**: delete its group and its users.
5. **Remove the client**: **Remove** in its row, then **Save clients**. The answer reminds you of the Splunk role `aeth_client_acme_corp`: Setup does
   not delete it, and whoever still holds it can go on searching the indexes. Delete it under `Settings > Roles`.
6. **Keep or delete the indexes.** The app never deletes an index. Set their retention, or delete them in Splunk when nobody needs them any more.

What stays: the record of the client, marked as removed, with its id. You find it at the end of the list under **Show removed**, with **Restore**. The
id is never given to anybody else. When you add a client of the same name again, it gets a new id (`acme-corp-2`). If it is the same client, use
**Restore** instead.


### C.10 A complete example: two clients, from zero to the first alert

You look after two organisations. *ACME Corp* is new and sends nothing yet. *Beta Ltd* is already there: its logs lie in the indexes `beta_win` and
`beta_fw`. At the end each of them has one alert, and somebody at Beta can sign in.

**1. Name your own site.** **Setup > Data**, "Name of this site": `Our SOC`. Press **Scan again**: that stores it.

**2. Add ACME Corp.** **Setup > Clients**, **+ Add a client**:

| Field | Value |
|---|---|
| Client name | `ACME Corp` |
| Where its logs are | its own index on this Splunk |
| Index names | `acme_corp` (stands there already) |
| Create this index now | ticked |
| Keep this client's evidence in its own index | ticked: `acme_corp_aeth` |

Press **Add**.

**3. Add Beta Ltd.** Once more **+ Add a client**:

| Field | Value |
|---|---|
| Client name | `Beta Ltd` |
| Index names | `beta_win, beta_fw` |
| Create this index now | ticked by itself, because the evidence index is new. The page says "beta_win: exists · beta_fw: exists · beta_win_aeth: not on this Splunk yet". Leave it: indexes that exist are not touched. |
| Keep this client's evidence in its own index | ticked: `beta_win_aeth` |

Press **Add**, then **Save clients**. The answer (the two clients may stand in the other order):

```text
Saved: 2 clients. 5 indexes are recognised by name. 2 search macros written. Indexes:
ACME Corp: created acme_corp, acme_corp_aeth. Beta Ltd: created beta_win_aeth; beta_win,
beta_fw already existed.
```

Now there are two macros: `aeth_c_acme_corp` = `(index="acme_corp")` and `aeth_c_beta_ltd` = `(index="beta_win" OR index="beta_fw")`.

**4. Look at Access.** Under **Setup > Access** a line may say "Held the detections that cannot be split per client (they would mix clients). Choose
Run below to switch them back on." That is right. Leave it.

**5. Let ACME's logs in.** On a Windows computer of ACME, in the forwarder's `inputs.conf`, set `index = acme_corp` as shown in C.2, and restart the
forwarder. After a minute:

```spl
index=acme_corp earliest=-15m | stats count by host sourcetype
```

**6. Teach the sources the new indexes.** **Setup > Data**, **Scan again**. Next to `windows_security` stands now **Add new index**. Press
**Switch on everything found**.

**7. Does every event find its client?**

```spl
| tstats count where index=acme_corp OR index=beta_* earliest=-1h by index host sourcetype
| `aeth_client_tstats` | stats sum(count) as events by aeth_client index
```

```text
 aeth_client   index       events
 -----------   ---------   ------
 acme-corp     acme_corp      512
 beta-ltd      beta_fw      18230
 beta-ltd      beta_win      2417
```

A `-` in the first column would mean: this index belongs to nobody. Then go back to step 3.

**8. Send a test through the queue.** Both clients have a computer called `DC01`. That is on purpose:

```spl
| makeresults | eval index=split("acme_corp,beta_win",",") | mvexpand index
| eval host="DC01", user="test"
| sendalert aeth_queue param.rule="Test alert" param.severity="low"
    param.entity_fields="host,user"
```

The queue shows two alerts, not one:

| Title | Entity | Client |
|---|---|---|
| ACME Corp - Test alert | DC01 / test | ACME Corp |
| Beta Ltd - Test alert | DC01 / test | Beta Ltd |

Open one and press **Evidence**: its row lies in the client's own evidence index. Close both as benign.

**9. A real one.** Install the example pack of A.2, start the copied `whoami.exe` on ACME's computer as described there, and wait for the hourly
search. The alert reads: "ACME Corp - Example first pack: Program started from the Public folder".

**10. Decide something for one client only.** On this alert press **Mute for this entity**. "Applies to" says **Only ACME Corp**. Write why, press
**Mute**. The same thing on a computer of Beta will still open an alert. Look at **Detect > Tuning**: the mute stands there with the name ACME Corp,
and with **Unmute**.

**11. A login for Beta.** Follow C.7: **Setup > Access**, press **Check**; **Setup > Users**, **+ Add a group** `Beta staff`, client team, tick
`Beta Ltd`; make the Splunk user `beta.reader` with the role `aeth_g_beta_staff` and no other; look at the view as admin; sign in as this user.

| Beta's user | Sees |
|---|---|
| Triage queue | Beta's alerts only |
| Search `index=*` | `beta_win`, `beta_fw`, `beta_win_aeth` |
| Search `` `aeth_c_acme_corp` `` | Splunk says that this macro cannot be found |
| Setup | not in the menu, and refused by address |

Done. The third client takes five minutes.


### C.11 Checklist

For each new client:

- [ ] It has an index of its own, or patterns that fit all of its hosts and nobody else's.
- [ ] The index name follows your scheme, and gives nothing away.
- [ ] Added and saved. The answer says "recognised by name", and there is no warning you have not understood.
- [ ] Evidence index: own or shared, on purpose.
- [ ] Logs arrive in the index.
- [ ] **Setup > Data**: scanned again, **Add new index** pressed.
- [ ] The search of C.4 shows the client's id for all of its indexes, and no `-`.
- [ ] A test alert carries the client's name.
- [ ] Your own packs and alerts that count use `` `aeth_client` ``.
- [ ] Jira project, domains and AI limit are set, or left empty on purpose.
- [ ] Retention of its indexes is what the contract says.

Before the first login:

- [ ] The client has an own index and no patterns.
- [ ] The queue is locked, and the gate is running.
- [ ] The user holds the group's role and no other.
- [ ] **Check** finds nothing.
- [ ] You have signed in as this user and searched `index=*`.
- [ ] You have read "What a client's user can still see" and can live with it.

Once a month: press **Check** again, look for alerts under "This site" that belong to a client, and look through **Show removed** for roles that are
still in Splunk.


### C.12 Mistakes, and how to notice them

| You notice | The reason | Cure |
|---|---|---|
| The client exists, logs arrive, but there are no alerts | The sources do not read the new index. | **Setup > Data**, **Scan again**, **Add new index** |
| Alerts of a client stand under "This site" | A pack or an own alert counts without `` `aeth_client` ``. Or the index is in nobody's list. Or it is a detection that runs although it cannot be split. | Look at the rule: A.4, B.6. Look at the index: search in C.4. |
| Alerts of one client stand under another | A pattern is too wide: `a*` also fits `acme`. Or a new host does not fit its host pattern, and another client's pattern takes it. | Name indexes exactly. Read the warnings on **Save clients**. |
| Two clients in one alert | A detection counts without the client. | `` `aeth_client` `` before the count |
| "Client "..." has the index pattern * ..." on saving | `*` alone would claim every event of everybody. | Name the indexes. |
| A client has one index of its own and a share of another, and most of its events are not recognised | The host patterns count for both indexes. | A second client for the shared part, or an index of its own |
| No evidence behind **Evidence** | The evidence index does not exist or was deleted. The queue then writes to `aeth_audit`, and its log says "index ... did not take this client's events". | Create the index, or empty the field. |
| A client's user sees other clients' logs in the search bar | The user also holds `user`, `power` or another wide role. | **Setup > Users**, **Leave only the group roles** |
| A client's user sees an empty queue | No role of this client, or the client is removed. Or there are simply no alerts. | View as this role (C.7, step 5) |
| Your own analyst sees nothing | The queue is locked, and the analyst has no SOC role. | **Setup > Access**, SOC roles |
| A removed client's logs open alerts under "This site" | The logs still arrive. | Stop them; or restore the client and switch it **off** instead. |
| Alerts of a paused client are missing, although you want them | The client is **off**. | Tick **on**, save. |


### C.13 Messages when you save clients

**Errors.** They stand above the list, and nothing is saved until they are gone: "Not saved: 2 problems to fix first."

| Message (shortened) | Cure |
|---|---|
| Client "..." has no index pattern. / The client with ... has no name. | Fill it in, or remove the row. |
| ... the index pattern "a b" has a character that is not allowed | Letters, digits, `_ - : .` and `*` only. Commas between patterns, no spaces inside. |
| ... has the index pattern * with no server, host or sourcetype pattern: it would claim every event. | Name the indexes. |
| Clients "A" and "B" have the same rule (index ..., host ..., sourcetype ...): only one client can own it. | One of them has to give it up. A client that is switched off keeps its rules: remove it to free them. |
| ... would share one Splunk role ... their ids differ only in "-" and "_". | Remove one of the two and add it again under another name. |
| ... the index "..." cannot be created: ... | Small letters, digits, `_` and `-`, first a letter or a digit, at most 80 characters; not `main`, `summary`, `history`, and nothing that begins with `_`. |
| ... the evidence index ... is one of this client's own log indexes. / ... is a log index of client "...". | Evidence needs an index without logs. |
| ... have the same evidence index (...) | One for each, or leave both empty. |
| The pattern ... of client "A" covers ..., the evidence index of client "B". | Make the pattern of A narrower, or give B's evidence index a name it does not cover. |
| ... there is no index ... on this Splunk, so this client's evidence would be lost. | Create it first, or empty the field. |
| ... the evidence index ... already takes in logs (...). | Name another index. |
| ... the Jira project key "..." is not a project key / "..." is not a domain name / AI alerts per run must be a whole number from 1 to 500 / "..." is not a Splunk role name | Correct the field under **More**. |
| ... too many overlapping rules to write a safe macro; give this client its own index. | The patterns of many clients overlap. |
| ... (HTTP 403), "You need the admin role." | Sign in as admin. |

**Warnings.** The clients are saved, but read them once:

| Message (shortened) | Meaning |
|---|---|
| ... this client shares an index; its data is separated by rule, not by storage. | Arrangement D of C.2. No login is possible for this client. |
| The pattern ... of client "A" also covers the index ..., which client "B" names exactly. | B gets this index, A the rest. Is that what you want? |
| Client "A" has main on server s1; client "B" has main on any server | A gets it on s1, B everywhere else. |
| The pattern ... also covers ..., the evidence index of the same client | Its own evidence would be read as its logs. Give the evidence index another name. |
| The domain ... is listed for client "A" and for client "B" | Records for it can belong to one of them only. |
| ... would have the same search macro | Only the first of the two gets one. |
| The client map would hold ... rules. | Above 5,000 rules the detections get slower. Use fewer, wider patterns. |

**After saving:**

| Message | Meaning |
|---|---|
| Waiting for the access settings… | You save your first client before **Setup > Access** has been read. It goes on by itself. |
| No client was saved: the access settings are not read, ... | The first client is not saved without them, because an old **Run** in them would let the detections that cannot be split mix its logs with the next client's. Do what the end of the line says, then press **Save clients** again. What you typed stays. |
| No client was saved: the choice of Hold or Run from before there were clients could not be cleared (...). | Splunk refused that write. Press **Save clients** again; "HTTP 403" means sign in as admin. |
| The clients were saved, but the client map could not be rebuilt (...). | Alerts still get their client from the old map. Press **Save clients** again. |
| The client map has not been built from this list yet: press Save clients. | The same, seen when the page opens. |
| The client map was written by an earlier version of the app: press Save clients to write it again. | Seen once after an upgrade to build 183. Press it (C.4). |
| ... That the map is new could not be noted, so Save clients writes it once more next time. | The clients are saved and the map is right. The page may ask once more. |
| 2 search macros are not written yet or out of date: press Save clients to write them. | Normal after an upgrade. |
| Could not read the client registry (...). ... looks again by itself… | The KV store does not answer, mostly because Splunk was just started. Wait: the list comes by itself. |
| Could not read the client registry (...), so clients cannot be saved from this page right now. | It did not answer for about three minutes, or Splunk refused it. The button **Read again** stands below: press it later, after a refusal once you are signed in as admin. What you typed into the list stays. |
| Saved: ... Under Access: The lock could not be brought up to date with the clients (...). ... | The clients are saved. Under **Setup > Access** press **Save access**, after **Read again** when the line asks for it. Until then **Finish setup** asks for it once before it goes on. |
| Saved: ... Under Access: Could not finish holding the detections: ... | The clients are saved, but some detections that cannot be split still run for all of them. Under **Setup > Access** choose **Hold** and press **Apply**, after **Read again** when the line asks for it. |
| Saved: ... Under Access: No client is left, but ... | The clients are saved, but detections may still be switched off although no client is left. Under **Setup > Access** choose **Run** and press **Apply**, after **Read again** when the line asks for it. |


### C.14 Behind the curtain

The client list is the KV collection `aeth_clients`. From it the saved search `AETH Clients - Rebuild map` writes the two tables that detections look
clients up in: `aeth_client_index` for exact index names, and the lookup `aeth_client_map` for everything with a pattern. In the first one the key of an evidence index begins with `ev:`,
that of any other index with `ix:`; so the detections know which one comes before every pattern. **Save clients** starts the search.
Do not edit these by hand: Setup checks what it writes, a search does not. A client record written by something else can be read in different ways by the search, by Setup and by the queue, for example a mode in capitals or a list like `*,pc1`. The design in full is in `TENANCY.md` in the source.

---

[Contents](README.md) | [Back: B. An alert of your own](10-an-alert-of-your-own.md)

Aeternae SOC Community Edition, version 0.11.0 build 193. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
