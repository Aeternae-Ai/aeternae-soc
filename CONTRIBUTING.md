# Building on Aeternae SOC

Changes are welcome, small ones most of all. You do not have to be a programmer: a report from a Splunk we have never seen, or
a sentence that was hard to understand, helps as much as code.

## Ground rules

- **Share what you change.** This is a community project: improvements and modified versions are meant to be published, so that
  everybody has them. The app is under the GNU General Public License, version 3; what that asks for is in `LICENSING.md`. What you send in comes
  under the same licence, and you keep your own copyright.
- **The notices, the names and the logo stay.** The licence notice at the top of the source files, the legal line at the foot of the pages, the mark in the
  top bar and the app icon are not removed or replaced. Add your own name next to them (Setup has a field "Name of this site"). The
  full rule and the checks are in `BRANDING.md`.
- **No invented field names, hashes or sources.** A rule, mapping or profile is accepted only with evidence: a unit test, real
  events, or the vendor's published schema.
- **No secrets and nothing private in the repository.** No keys, no host or user names, no addresses, no log lines of real
  systems. Use `example.com`, `192.0.2.x`, `alice`.
- **Only what you may give.** Do not copy rules or code from a project whose licence does not allow it, or that has none. Say
  where something comes from. Rule sets of others under the GPL are not taken into this repository.

## Before you start

The [application atlas](docs/atlas/README.md) says where everything is: architecture, developer manual, every search, function, setting and file. If you work with an AI assistant, let it
load the skills in `.claude/skills/` (`aeternae-soc` is their index, `aeternae-soc-developer` for the code, `aeternae-soc-detections` for detections). `docs/install`, `docs/atlas` and the skills' reference files are
made from the source by program: mend the source, or open an issue about the text; a change in those files is lost with the next release.

## Where things go

| You want to add | Where | How it is checked |
|---|---|---|
| A detection | `pipeline/rules/aeth/<area>/<name>.yml` (Sigma YAML with `aeth_tests`; `pipeline/RULE_WRITING.md`) | `python3 -m aeth_pipeline lint`, then unit tests and a noise check inside Splunk |
| A pack of detections | one JSON file (`PACKS.md`) | `python3 -m aeth_pipeline pack check FILE`; Splunk checks it again when it is installed |
| A log source | `pipeline/aeth_pipeline/logsources.py` (macro, field map, `SIGNATURES` sourcetypes) | field coverage in Setup against real events |
| A vendor field profile | `default/props.conf` stanza for the sourcetype, or `python3 -m aeth_pipeline profiles` | "N of M seen" in Setup must go up on real data |
| An AI profile (soul) | `aeternae_threat_hunting/bin/souls/<id>.md` (header `name`, `tools`) | appears in the AI box; `BASE_RULES` cannot be overridden |
| A ticket system | a description in JSON (`TICKETS.md`); only if that cannot express it, a `Provider` subclass in `bin/aeth_ticket.py` | `tests/test_ticket_systems.py`, `tests/test_ticket.py` with a fake HTTP function |
| An enrichment source | follow `bin/aeth_hudson.py`: settings in KV `aeth_settings`, key in `storage/passwords`, rows to the queue | a test with a fake HTTP function; never store secrets from the data |

## Set up

You need Python 3.11 or newer and Node.js 20 or newer.

    pip install -r pipeline/requirements.txt

## Test, package, try

    sh tests/run_all.sh                                  # everything that can be checked without a Splunk
    python3 tools/check_app.py                           # the rules an app package has to keep
    cd pipeline && python3 -m aeth_pipeline package      # makes state/aeternae_threat_hunting.tgz
    python3 -m aeth_pipeline split                       # out of that package: without the test events, without the detections (for Splunkbase), and both alone
    python3 -m aeth_pipeline release                     # both in one go: the five files of a release under their names, with SHA256SUMS.txt

`tests/run_all.sh` is the authoritative check; it also runs on every pull request. Install the package in a Splunk that is not
your production one: **Install app from file**, "Upgrade app" ticked, then restart Splunk: the gate for client logins is read when it starts. Splunk's
trial or developer licence is enough for that (`README.md`, "Which Splunk licence").

Splunk's own checker, if you want it as well: `pip install splunk-appinspect`, then
`splunk-appinspect inspect pipeline/state/aeternae_threat_hunting.tgz --mode precert`. Since build 181 it reports no failure
(AppInspect 4.4.1), and `tools/check_app.py` refuses what it used to fail on. It still warns about a few things we know about:
the bundled SDK is 2.1.1 and not 3.x (3.x needs Python 3.13; Splunk 9 brings 3.7 or 3.9), `rm -f` in three Linux detections,
sourcetype names with a slash in them, the stanza `[access_combined]` that gives web access logs their CIM field names, and the
addresses in the examples of one pack. Since build 184 the shipped permissions (`metadata/default.meta`) name `sc_admin` wherever
they name `admin`, and `tools/check_app.py` refuses a list of roles in that file that names one without the other (a list on the
line of its key `access`). The lists Setup saves on a server follow its own rules (`TENANCY.md`, "Access") and may differ.
Since build 186 `tools/check_app.py` also holds what Splunk's page of requirements for apps asks of a package and AppInspect does not look at (`is_visible` 0 or 1, no empty lookup, both ends of every search's time, at most 12 runs an hour, no `index=*`); the changelog of build 186 says where the package departs from that page and why.
Since build 185 `app.conf` leaves `check_for_updates` on, because Splunkbase's upload page refuses a package that switches it off;
AppInspect warns about that, with its rule for apps that are not on Splunkbase, and `tools/check_app.py` refuses the setting off.

You do not have to rebuild the detections. That needs the rule sets and a Splunk (`pipeline/README.md`); we do it before a release.

## A pull request

* One thing at a time, and say why.
* Say how you tried it: which Splunk, which operating system. "Not tried in a Splunk" is an answer too.
* A line in `CHANGELOG.md`, and "Do once:" if an admin has to do something after the upgrade.
* New source files carry the licence notice: `python3 -m aeth_pipeline package` writes it, and the tests stop without it.
* Texts: plain and short, and true. Full sentences end with a full stop.

`AGENTS.md` describes the insides, for people and for coding agents; its rules hold for both.
