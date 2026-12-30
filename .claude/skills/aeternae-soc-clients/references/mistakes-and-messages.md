# Mistakes, messages, and what lies behind

From the Aeternae SOC manual, version 0.11.0 build 192. Section numbers are the book's.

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
