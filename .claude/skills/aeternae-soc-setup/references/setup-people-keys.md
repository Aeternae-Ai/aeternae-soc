# Setup: clients in short, noise governor, users, access, keys

From the Aeternae SOC manual, version 0.11.0 build 193. Section numbers are the book's.

### 3.3 Clients, and the noise governor

#### Clients

**What it is for.** For people who look after several organisations in one Splunk. A client is a name and where its logs are. Alerts, tickets and tasks carry the name.
**One organisation only? Leave the list empty.** The chapter "Clients" explains every field, shared indexes, evidence indexes and logins. In short:

| Control | What it does |
|---|---|
| **+ Add a client** | Opens a form: **Client name**, **Where its logs are**, **Index names**, the ticks **Create this index now** and **Keep this client's evidence in its own index**, and **More settings (optional)**. **Add** puts it in the list. Nothing is written yet. |
| **Save clients** | Creates the indexes, writes the records, one search macro for each client (`aeth_c_...`) and the table that says whose log is whose. |
| **Filter by name, id or index** | Narrows the list. |
| **on** | Off: the data is still recognised as theirs, but opens no alerts. |
| **More** | Patterns for shared indexes, server, evidence index, roles, Jira project, domains for Hudson Rock, AI alerts per run. |
| **Copy** | Copies the client's search macro. |
| **Remove**, **Show removed**, **Restore** | A removed client keeps its record and its id. It can be restored. |
| **Paste many** | One client for each line, for a long list. |

#### Noise governor

**What it is for.** It silences a detection that opens too many alerts, by itself. It stands in the section Clients, but it is useful for one organisation as well.

| Control | What to enter | Default |
|---|---|---|
| **Silence a detection for a client after ... alerts in 24 hours. 0 = off.** | A whole number of up to 6 digits | 0, off |
| **Save** | Stores it in `aeth_settings`, record `queue` | |

**What happens.** When a shipped or packed detection opens as many alerts in 24 hours as you typed, it is switched off for that client (or for your site when you have
no clients). One low alert "Engine: a noisy detection was silenced" says so. It stays off until somebody presses **Restore** on **Detect > Tuning**. Other clients keep it.

**What it costs you.** A silenced detection is blind until you look. If an attacker sets off the same detection the next day, there is no alert. So the app ships with it off.

**For a small site:** leave it at 0 in the first week, so that you see what your site is like. After tuning, 50 is a reasonable net against a sudden flood. Then
read the "Engine" alerts, they are the only sign.

Without the governor nothing is dropped either: when one detection opens 500 new alerts or more in one run, all are kept, and one alert "Engine: a detection is flooding" tells you.

| Message | Meaning |
|---|---|
| "Off: every hit becomes an alert." | As shipped. |
| "On: a detection is silenced for a client after 50 alerts in 24 hours." | On. |
| "Type a whole number: 0 for off, or the number of alerts." | The field holds something else. |
| "Could not read the queue setting (HTTP 503). ... looks again by itself…" | Wait. After about three minutes it says "press Read again": press that button. If it stays, the KV store. |


### 3.4 Users: groups and people

**What it is for.** It puts Splunk's users into groups. A group says which clients its members see and what they may do.
**When you need it.** With two or more people. Alone, you need nothing here: `admin` sees and may do everything.

The page makes no users. New people are made in Splunk: **Settings > Users > New User**. They show up here at once. Behind each group is one Splunk role named `aeth_g_...`;
being in the group means holding that role.

#### Groups

| Kind | Members see | Members may | The role inherits |
|---|---|---|---|
| **SOC team: works every client** | Everything | Everything but Setup | Splunk's role `user`, so all indexes. The role is added to the SOC roles under Access. |
| **Client team: sees only the clients ticked** | The ticked clients | What you tick | The roles of these clients, so their indexes and no others |

| Control | What to enter, what happens |
|---|---|
| **+ Add a group** | Opens the form. |
| **Group name** | Up to 40 characters, each name once. |
| **Kind** | See above. |
| **Sees** | Only for a client team: tick the clients. A client that shares an index cannot be ticked, because a Splunk role cannot be limited to a part of an index. |
| **May** | Only for a client team: change alerts, add notes, open and update tickets, use the job board, use the AI. |
| **Add group**, **Save group** | Makes the Splunk role and the record. For a SOC team it also saves the section Access. |
| **Edit** | Changes it. |
| **Delete** | Asks once ("Click again to delete"). Takes the role off all members and deletes it. |

#### Users

| Column or control | Meaning |
|---|---|
| **Filter by user, name or role** | Narrows the list. The first 200 are shown. |
| **Sees** | "every client", the names of clients, or "no client". |
| **Groups** | The groups, each with an x that takes the user out. **add to a group…** puts them in. It counts at once. |
| **Splunk roles** | All roles the user holds. |
| Warning "Also holds user, which searches every index..." with the button **Leave only the group roles** | This client user can read all logs from the search bar. Press the button: it leaves them only the roles of their client groups. |

| Message | What to do |
|---|---|
| "Groups are not available yet: Splunk has to be restarted once after this upgrade" | Restart Splunk. |
| "Not deleted: ... would be left with no role at all." | Give this person another role first. |
| "Splunk refused (HTTP ...). ... comes from LDAP: their roles are set by the group mapping in Splunk" | Map the role `aeth_g_...` under Settings > Authentication methods. |
| "Tick at least one client." | A client team without a client sees nothing. |

**For a small site:** two or three colleagues who work alerts: one group "SOC", kind SOC team, everybody in it. A manager who only reads: no group.

**How to check:** the column **Sees** says "every client" for your people. Let one of them sign in and open **Triage queue**.


### 3.5 Access

**What it is for.** Who may read and change the alert queue.
**When you need it.** Once, to look at it. Again when people or clients come.

#### Your team

| Field | What to enter | Default |
|---|---|---|
| **SOC roles** | Splunk roles whose users work the whole queue, separated by commas. `admin` is always in it | `admin, power` |
| **Alert queue: Locked to the SOC roles** | Ticked: only the SOC roles can open the queue's storage. Not ticked: every role that can open the app | Ticked as shipped |
| **Client logins may** | What a client user may do who is in no group: **change alerts**, **add notes**, **open and update tickets**, **use the job board**, **use the AI** | All five ticked |
| **Save access** | Looks whether Splunk has the roles, writes the permission lists of 14 KV collections (the lock is about 12 of them), of the client tables and of each client's macro, checks what Splunk stored for those 12, then saves the settings (`aeth_settings`, record `access`). Keep the page open until it says "Saved" | |

**For a small site:** keep the lock on. If a colleague shall work alerts, give them the role `power`, or make a group (3.4). Do not add the role `user`
to the SOC roles unless everybody in Splunk may see every alert.

With the lock on, somebody who holds only the role `user` cannot read the queue ("The queue could not be read yet: GET 403. ..."), also when there are no clients. That is meant so.

| Message | Meaning and what to do |
|---|---|
| "The alert queue is locked to: admin, power." | Good. As long as the lists still come from the app (neither **Save access** nor **Save clients** has written them), the line also names `sc_admin`: that is the admin role of Splunk Cloud, which the app's permissions name beside `admin` since build 184. On Splunk Enterprise there is no such role unless you make one; a role of that name is an administrator's, so never give it to a client's users. After **Save access** the line names your SOC roles. |
| "The alert queue is readable by every role that can open the app." | The lock is off. |
| "The lock is incomplete: ... are still open. Press Save access." | Press it. It happens after an upgrade. |
| "The access lists differ. Press Save access to make them match." | Press it. |
| "Not a role name: ..." | A role name has small letters, digits, `_` and `-`. |
| "Not saved: this Splunk has no role called ..." | Look the name up under Settings > Roles. A name nobody holds would lock people out. |
| "Not saved completely: Could not change: ... Press Save access again." | Press again. If it stays, you do not have the admin role, or Splunk's store does not answer (part 5). |
| "Not started: Finish setup is at work ..." | You pressed a button while **Finish setup** was leaving the page. Nothing was written. Open Setup again and press it there. |
| "Not saved: the clients could not be read yet, and their roles would lose their access. ..." | Wait a minute, press **Save access** again. If it stays, press **Read again** under the clients. |

#### Client logins (optional)

Only when a client's own staff, or somebody who may see one client only, signs in to this Splunk. See the chapter "Clients".

| Control | What happens |
|---|---|
| **Role for a client**: choose, **Create or update the role** | Makes the role `aeth_client_...`. It can search this client's indexes and nothing else. Give it, and no other role, to the client's users. |
| **Check roles and users**: **Check** | Looks whether the gate runs, whether a client role holds a right that defeats the separation, and whether a client user also holds a role that searches every index. |

| Message | What to do |
|---|---|
| "The gate is running. No client role holds a capability that defeats the client split." | Good. |
| "The gate is not running: restart Splunk once (Settings > Server controls)." | Restart Splunk. The page says this only when Splunk answers that there is no gate (404). |
| "Could not check whether the gate is running (...). ..." | No verdict: do what the end of the line says. "Splunk refused the question: sign in again as an admin.", "Splunk is still starting: wait a minute, then press Check again.", or "Press Check again; if it stays, look for aeth_gate in splunkd.log." |
| "These client users also hold a role that searches every index..." | Take the roles `user` and `power` off them (Settings > Users, or 3.4). |
| "More than a client role in Splunk..." | Change that role under Settings > Roles. |
| "Not done: a Splunk role can be limited to an index, not to a part of one..." | Give this client an index of its own first. |
| "Save the clients first." | Section Clients, **Save clients**. |

#### Housekeeping

| Control | What it is |
|---|---|
| **Keys for analysts**: **Check** | People without the admin role cannot read Splunk's password store. The app keeps the keys you saved in a sealed file on the server that its commands use for them. They can use a key but not see it. The line says which keys are ready: "Assigned analysts can use: AI (openai), tickets (jira)." |
| **Unsplittable detections**: **Run** or **Hold**, **Apply** | 123 detections use join, transaction or append and cannot keep clients apart. With clients, **Hold** switches them off for everybody. Without clients leave it on **Run**. The page chooses Hold by itself with the first client and Run again when the last one is gone; a **Run** that you apply while clients exist stays until then. If the detections are still held with no client left, because the page was closed too early or a write failed, Setup says so ("... are held, but no client is left") and has chosen **Run**: press **Apply**. The same the other way: "1 of the 123 detections ... are held, and no choice is stored: those that run mix clients" means that a client is there and holding them was cut off; "The 123 detections ... are held, but the choice is not stored yet" means that only the note of it is missing. **Hold** is chosen, press **Apply**. |

"Not ready for analysts: ... (the server could not write its sealed copy)" means that Splunk's user may not write into the folder `local` of the app. Correct the
permissions of that folder, then press **Check** again. The file is `local/aeth_keys.sealed`; it is made with a secret of this server and is useless on another one.


### 3.6 Keys: lookups, and Hudson Rock

#### Lookup keys (optional)

**What it is for.** On an alert with an outside address the link **Enrich IP** asks services on the internet what they know about it. In a search,
`| aethenrich field=src_ip` does the same for a column of addresses, domains or file hashes.
**When you need it.** When you want a second opinion in one click. The free threat lists and the network owner need no key and are on every alert already.

| Field | Service | What it answers | Where the key comes from |
|---|---|---|---|
| **AbuseIPDB** | abuseipdb.com | How often an address was reported, 0 to 100 | Free account, API section |
| **VirusTotal** | virustotal.com | How many scanners call an address, domain or file bad | Free account, your profile, API key. The free key is not for business use |
| **Shodan** | shodan.io | Open ports and known holes of an address | Account page |
| **GreyNoise** | greynoise.io | Whether the address scans the whole internet | Works without a key, with a lower limit |
| **Hudson Rock** | hudsonrock.com | Stolen passwords, see below | From Hudson Rock |
| **Save keys** | | Stores the keys you typed. Empty fields keep theirs | |

What is sent: a public address goes to GreyNoise, also without a key, and to AbuseIPDB, VirusTotal and Shodan when they have one; a domain or hash goes to VirusTotal only, when it has a key. Private addresses are never sent. An answer is kept for 24 hours. One search
asks for at most 25 new values (`limit=` up to 200).

| Message | Meaning |
|---|---|
| "Keys saved for AbuseIPDB, VirusTotal." | Good. |
| "No keys saved yet." | As shipped. |
| "Paste at least one key first." | All fields were empty. |
| Column `osint_errors` in the result: "virustotal: HTTPError HTTP 429" | The limit of your account is used up. Wait. |
| `osint_errors`: "... HTTP 401" or "HTTP 403" | The key is wrong, or may not do this. |
| `osint_kind` is "private" or "unknown" | Not an address on the internet, or no address, domain or hash at all. |

To change a key, save the new one over it. To remove one, see the end of 3.1.

**For a small site:** the free keys of AbuseIPDB and VirusTotal.

**How to check:** run `| makeresults | eval ip="8.8.8.8" | aethenrich field=ip`. Columns with the names of your services must appear.

#### Hudson Rock: stolen credentials (optional)

**What it is for.** Malware that steals passwords from PCs ("infostealer") is common, and the stolen lists are traded. Hudson Rock collects them. Every 6 hours the app asks for
accounts on your domains, and opens an alert for each new one.

| Field | What to enter | Default |
|---|---|---|
| **Switch Hudson Rock on** | Tick | Off |
| **Domains to watch** | Your mail and web domains, separated by commas: `example.com, example.org`. No `https://`, no `@` | empty |
| **Whose credentials** | Employees; Employees and third parties; Employees, customers and third parties | Employees |
| **Open a ticket for each new Hudson Rock alert** | Tick. Uses the system under Tickets, up to 10 every 15 minutes | Off |
| **Save** | Stores it (`aeth_settings`, record `hudson`) | |
| **Test the key and domains** | Saves, then asks for one page. Stores no result | |

What is sent: your domain names and the key. A password in the answer is dropped at once; it is never stored, shown or logged. The first run looks 90 days back.
Severity: employee high, third party medium, customer low. A second alert opens when another detection fires for an account whose password is known to be stolen.

| Message | What to do |
|---|---|
| "Key works. First page: 3 infected computers, 7 credentials for example.com." | Good. |
| "no Hudson Rock key saved: add it in Setup, section Keys, under Lookup keys" | Type it in the field **Hudson Rock** above, **Save keys**. |
| "Hudson Rock refused the key (HTTP 401)..." | Wrong key, or it may not use the search by domain. |
| "Hudson Rock rate limit reached; the next run will continue" | Nothing. |
| "Not a domain name: ..." | Write only the domain. |
| "List at least one domain first." | The field is empty. |
| "Last asked ...: 0 new." | It ran, nothing new. That is good news. |

**What to do with such an alert:** reset the password, end the account's sessions, and look at the named computer. The malware may still be there.
