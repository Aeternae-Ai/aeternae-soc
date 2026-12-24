#!/usr/bin/env python3
"""Looks things up in the index files of this skill (index/*.tsv), best match first. Standard library only.

    python3 scripts/find.py WORD [WORD...]          every word must occur in the name, the file or the description
    python3 scripts/find.py --kind function saveChecked       one index only: function, setting, file, search
    python3 scripts/find.py --file aeth_queue.py              everything in one file, in the order of its lines
    -n 40 shows more (15 is the default)

Line numbers belong to the version named in SKILL.md. When a line does not fit, search the source for the name.
"""
import glob, os, sys
HERE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "index")
def main(a):
    kind = want = None; n = 15; words = []
    while a:
        x = a.pop(0)
        if x == "--kind" and a: kind = a.pop(0)
        elif x == "--file" and a: want = a.pop(0).lower()
        elif x == "-n" and a: n = int(a.pop(0))
        elif x in ("-h", "--help"): sys.exit(__doc__)
        else: words.append(x.lower())
    if not words and not want: sys.exit(__doc__)
    hits = []
    for p in sorted(glob.glob(os.path.join(HERE, "*.tsv"))):
        k = {"searches": "search"}.get(os.path.basename(p)[:-4], os.path.basename(p)[:-5])
        if kind and not k.startswith(kind.rstrip("s")): continue
        for l in open(p, encoding="utf-8"):
            c = (l.rstrip("\n").split("\t") + [""] * 5)[:5]                         # name, file, line, signature, description
            name, file = c[0].lower(), c[1].lower()
            if want and want not in file: continue
            if not all(w in name or w in file or w in c[4].lower() or w in c[3].lower() for w in words): continue
            last = name.replace("#", ".").split(".")[-1]
            score = sum(9 if w in (name, last) else 5 if w in name else 2 if w in file else 1 for w in words)
            hits.append((-score if words else 0, file, int(c[2] or 0), k, c))
    hits.sort(key=lambda h: h[:3])
    for _, _, _, k, c in hits[:n]: print("%s  %s:%s  [%s]%s\n    %s" % (c[0], c[1], c[2], k, "  " + c[3] if c[3] and c[3] != c[0] else "", c[4]))
    print("%d found%s" % (len(hits), ", %d shown (-n shows more)" % n if len(hits) > n else ""))
if __name__ == "__main__": main(sys.argv[1:])
