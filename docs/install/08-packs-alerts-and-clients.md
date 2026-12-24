[Contents](README.md) | [Back: 5. When something does not work](07-when-something-does-not-work.md) | [Next: A. Making and installing packs](09-making-and-installing-packs.md)

# Packs, alerts and clients

This chapter is about what you add yourself: detections in a pack, an alert of your own, and the organisations you watch.

| I want to | Read |
|---|---|
| write several detections, keep versions of them, or give them to somebody | A. Making and installing packs |
| know when one particular thing happens on my Splunk | B. An alert of your own |
| watch more than one organisation from one console | C. Clients |

Each part starts with a walk that you can follow with your hands on the keyboard. The full reference comes after it.

**What you need.** The role `admin`: only an admin can open **Setup**. A text editor that saves plain text (UTF-8). For the optional commands on a
command line also the app's source with its folder `pipeline/`.

**Names in the examples are made up.** `ACME Corp`, `Beta Ltd`, `example.test`, and addresses that begin with `192.0.2.`, `198.51.100.` or
`203.0.113.` are there to be replaced. Commands that begin with `|` or `index=` go into Splunk's search page.

**A few words first.**

| Word | Meaning here |
|---|---|
| Detection | One search that looks for one suspicious thing, with a title, a severity and an explanation. Also called a rule. |
| Pack | One file with detections. |
| Source | The logs that a detection reads, for example "Windows process creation". |
| Macro | A named piece of a search in Splunk. You write its name between backquotes: `` `aeth_ls_windows_security` ``. |
| Entity | What an alert is about: a computer, a user, an address, or several of them together. |
| Parked | Kept in the list with the reason, but not run. |
| Client | An organisation whose logs you watch. |
| Default client | Everything that belongs to no client you defined: your own site. |

---

[Contents](README.md) | [Back: 5. When something does not work](07-when-something-does-not-work.md) | [Next: A. Making and installing packs](09-making-and-installing-packs.md)

Aeternae SOC Community Edition, version 0.11.0 build 176. Copyright (C) 2026 AETERNAE AI RESEARCH LLC (Aeternae Research), Joshua Ragland and Ashley Perez, https://aeternaeresearch.com. GPL-3.0-only with the additional terms in [LICENSING.md](../../LICENSING.md); the notice and the names stay when you pass it on.
