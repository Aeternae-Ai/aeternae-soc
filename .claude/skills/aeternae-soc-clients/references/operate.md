# Working the queue for many clients, changing and removing

From the Aeternae SOC manual, version 0.11.0 build 190. Section numbers are the book's.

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
