#!/usr/bin/env python3
"""Checks detection pack files the way Setup > Detection packs does before it installs one. Needs nothing but Python 3.

    python3 scripts/check_pack.py my.aethpack.json [more files]

The rules are taken from pipeline/aeth_pipeline/packs.py of the app. This checks the form only: whether a search finds anything, is too noisy or
passes its own tests, Setup finds out on the Splunk where the pack is installed.
"""
import json, re, sys

SEVERITIES = ("critical", "high", "medium", "low")


WRITES = re.compile(r"\|\s*(delete|outputlookup|outputcsv|collect|mcollect|meventcollect|tscollect|sendemail|sendalert|script|run|runshellscript|dbxquery|rest|map|loadjob)\b", re.I)


ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{1,80}$")


TECH = re.compile(r"^T\d{4}(\.\d{3})?$")


def balanced(q):
    depth, inq, i = 0, False, 0
    while i < len(q):
        ch = q[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            inq = not inq
        elif not inq and ch == "[":
            depth += 1
        elif not inq and ch == "]":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return depth == 0 and not inq


def mitre_list(m):
    a = m if isinstance(m, list) else str(m or "").split(",")
    return [str(x).strip().upper() for x in a if str(x).strip()]


PLACEHOLDER = re.compile(r"__your_\w+|<\s*(?:insert|enter|your)\s[^>|]{1,80}>", re.I)


def detection_problem(pack, d, seen):
    if not isinstance(d, dict):
        return "is not an object"
    if not ID.match(str(d.get("id") or "")):
        return "id: letters, digits and _ . - only, 2 to 81 characters"
    if d["id"] in seen:
        return "id is used twice in this pack"
    t = str(d.get("title") or "").strip()
    if not 3 <= len(t) <= 200:
        return "title: 3 to 200 characters"
    if d.get("severity") not in SEVERITIES:
        return "severity must be critical, high, medium or low"
    if any(not TECH.match(x) for x in mitre_list(d.get("mitre"))):
        return "mitre: technique ids like T1059 or T1059.001"
    q = str(d.get("search") or "").strip()
    if not 3 <= len(q) <= 20000:
        return "search: 3 to 20,000 characters"
    w = WRITES.search(q)
    if w:
        return 'the search must only look: it may not delete, write, send or run anything (found "%s")' % w.group(1)
    if not balanced(q):
        return 'the search has an unpaired [ ] or "'
    blank = PLACEHOLDER.search(q)
    if blank:
        return "has a placeholder that has to be filled in first (%s)" % blank.group(0)[:60]
    if d.get("source"):
        if d["source"] not in (pack.get("sources") or {}):
            return 'source "%s" is not in this pack\'s sources' % d["source"]
        if q.startswith("|"):
            return "a search that starts with | cannot have a source"
    elif not re.match(r"\s*(\||index\s*=|`|\()", q, re.I):
        return "without a source the search must start with index=, a macro or |"
    if "tests" in d:
        t = d["tests"]
        if not isinstance(t, list) or not 1 <= len(t) <= 12:
            return "tests: 1 to 12 of them"
        if any(not isinstance(x, dict) or not isinstance(x.get("expect"), bool) or not isinstance(x.get("event"), dict) or not x["event"] for x in t):
            return 'tests: each needs "event" (the log event as a JSON object) and "expect" (true or false)'
        if q.startswith("|"):
            return "a search that starts with | cannot have tests"
    return ""


def check(p):
    """(problems that stop the install, [(detection id, problem)] for detections that would be parked)."""
    problems, bad, seen = [], [], set()
    if not isinstance(p, dict):
        return ["This is not a pack file: it has to be a JSON object."], []
    if p.get("aeth_pack") != 1:
        problems.append('"aeth_pack": 1 is missing')
    if not re.match(r"^[a-z][a-z0-9_]{2,30}$", str(p.get("id") or "")):
        problems.append("id: lower-case letters, digits and _ only, 3 to 31 characters, starting with a letter")
    if not re.match(r"^[A-Za-z0-9][A-Za-z0-9 _.,()&+\-]{2,79}$", str(p.get("name") or "")):
        problems.append("name: letters, digits, spaces and _ . , ( ) & + - only, 3 to 80 characters")
    if not re.match(r"^[0-9A-Za-z][0-9A-Za-z._\-]{0,30}$", str(p.get("version") or "")):
        problems.append("version: for example 1.0.0 or 2026.12.22")
    if not str(p.get("license") or "").strip():
        problems.append("license is missing")
    src = p.get("sources") or {}
    if not isinstance(src, dict):
        problems.append("sources must be an object")
        src = {}
    for k, s in src.items():
        if not isinstance(s, dict):
            problems.append('source "%s": an object with "uses" or "find", not a text' % k)
            continue
        if not re.match(r"^[a-z][a-z0-9_]{1,40}$", k):
            problems.append('source "%s": lower-case letters, digits and _ only' % k)
        elif s.get("uses"):
            if not re.match(r"^aeth_(ls|escu_src)_[a-z0-9_]+$", s["uses"]):
                problems.append('source "%s": uses must name one of the app\'s own source macros' % k)
        elif not re.match(r"^[^|`\[\]]{3,400}$", str(s.get("find") or "")):
            problems.append('source "%s": find says what selects its events, without | ` [ ]' % k)
    dets = p.get("detections")
    if not isinstance(dets, list) or not dets:
        problems.append("detections is empty")
    elif len(dets) > 2000:
        problems.append("more than 2,000 detections in one pack: split it")
    elif not problems:
        for i, d in enumerate(dets):
            why = detection_problem(p, d, seen)
            if why:
                bad.append((str(d.get("id") if isinstance(d, dict) else "#%d" % (i + 1)), why))
            else:
                seen.add(d["id"])
    return problems, bad


if __name__ == "__main__":
    if len(sys.argv) < 2: sys.exit(__doc__)
    worst = 0
    for f in sys.argv[1:]:
        try: p = json.load(open(f, encoding="utf-8"))
        except (OSError, ValueError) as e: print("%s: cannot be read as JSON: %s" % (f, e)); worst = 1; continue
        texts = [k for k, v in (p.get("sources") or {}).items() if not isinstance(v, dict)] if isinstance(p, dict) and isinstance(p.get("sources"), dict) else []
        if texts: print("%s: NOT a valid pack: a source is an object with \"uses\" or \"find\", not a text: %s" % (f, ", ".join(texts))); worst = 1; continue
        problems, parked = check(p); n = len(p.get("detections") or []) if isinstance(p, dict) else 0
        print("%s: %s, %d detections, %d would be parked" % (f, "NOT a valid pack" if problems else "valid", n, len(parked)))
        for x in problems: print("  stops the install: " + x)
        for i, why in parked: print("  parked: %s: %s" % (i, why))
        untested = [d.get("id") for d in (p.get("detections") or []) if isinstance(d, dict) and not d.get("tests")] if isinstance(p, dict) else []
        if untested: print("  without tests of their own: " + ", ".join(map(str, untested[:12])) + (" ..." if len(untested) > 12 else ""))
        worst = worst or bool(problems or parked)
    sys.exit(1 if worst else 0)
