# Giving a client's staff a login

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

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
