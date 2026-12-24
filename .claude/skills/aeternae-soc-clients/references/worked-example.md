# Two clients from zero to the first alert, with checklist

From the Aeternae SOC manual, version 0.11.0 build 175. Section numbers are the book's.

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
