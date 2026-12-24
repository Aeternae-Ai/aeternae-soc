#!/usr/bin/env python3
"""Where is it described? Searches the headings and the indexes of all Aeternae skills that lie beside this one. Standard library only.

    python3 scripts/where.py parked reason            every word must occur; headings first, then functions, settings, searches and files
    python3 scripts/where.py --text "HTTP 503"        looks through the whole text of the pages, for messages
    -n 30 shows more of each kind (10 is the default)
"""
import glob, os, sys
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def skills():
    out = []
    for d in sorted(glob.glob(os.path.join(os.path.dirname(HERE), "aeternae-*"))):
        if os.path.isfile(os.path.join(d, "SKILL.md")) and os.path.abspath(d) != HERE: out.append(d)
    return out


def main(args):
    n, text = 10, False; words = []
    while args:
        a = args.pop(0)
        if a == "-n" and args: n = int(args.pop(0))
        elif a == "--text": text = True
        else: words.append(a.lower())
    here = skills()
    if not words: print(__doc__); return 0
    if not here: print("No other Aeternae skill lies beside this one: %s" % os.path.dirname(HERE)); return 1
    heads, lines, names = [], [], []
    for d in here:
        s = os.path.basename(d)
        for p in sorted(glob.glob(os.path.join(d, "SKILL.md")) + glob.glob(os.path.join(d, "references", "**", "*.md"), recursive=True)):
            fence = False; under = ""; top = True                       # the header of a skill is not a page
            for i, l in enumerate(open(p, encoding="utf-8", errors="replace"), 1):
                if top: top = not (l.startswith("#") or i > 40 or os.sep + "references" + os.sep in p)
                if top: continue
                if l.lstrip().startswith(("```", "~~~")): fence = not fence
                head = not fence and l.startswith("#")
                if head: under = l.strip("# \n")
                if all(w in l.lower() for w in words):
                    where = "%s/%s:%d" % (s, os.path.relpath(p, d).replace(os.sep, "/"), i)
                    if head: heads.append((where, l.strip("# \n")))
                    else: lines.append((where, "%s: %s" % (under[:50], " ".join(l.split())[:170])))
        for p in sorted(glob.glob(os.path.join(d, "index", "*.tsv"))):
            for l in open(p, encoding="utf-8", errors="replace"):
                if all(w in l.lower() for w in words): names.append(("%s/index/%s" % (s, os.path.basename(p)), "  ".join(x for x in l.rstrip("\n").split("\t") if x)[:200]))
    for title, rows in (("Pages with this heading", heads), ("In the text", lines if text or not heads else []), ("In the indexes (more: scripts/find.py of that skill)", names)):
        if rows: print("%s: %d" % (title, len(rows))); print("\n".join("  %s  %s" % r for r in rows[:n])); print()
    if not heads and not lines and not names: print("nothing found; try one word, or another"); return 1
    return 0


if __name__ == "__main__": sys.exit(main(sys.argv[1:]))
