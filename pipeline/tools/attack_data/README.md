# Attack data test bed

Real events for sources BOTS v3 does not cover (Linux Sysmon, Okta, Google Workspace, CrowdStrike, Cisco, Kubernetes and more), from
[splunk/attack_data](https://github.com/splunk/attack_data) (Apache 2.0). Used to check source recognition, field coverage and
detections against data this install does not collect.

1. `build_manifest.py <clone of attack_data> attack_manifest.json` lists every dataset file that has a sourcetype in its YAML
   (2,049 files, 9.06 GB in December 2026; 835 files without metadata are left out). Clone with `GIT_LFS_SKIP_SMUDGE=1`.
2. `fetch_attack_data.py [workers]` next to the manifest downloads the files and writes `fetch_progress.json`. `finished` there only says that the run ended: rerun it until `failed` is 0 and `done` equals `total`.
3. Index into `aeth_attackdata`, one oneshot input per file with the manifest's sourcetype and source. Mind the licence: 9 GB is
   most of a 10 GB/day developer licence, so split it over two days.

Never point live source macros at `aeth_attackdata`: it is replayed attack traffic and would fill the queue.
