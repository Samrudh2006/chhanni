#!/usr/bin/env python3
"""engine_check.py - do the Python and the browser engines agree, message by message?

The workspace reads headers in JavaScript. chhanni.py reads them in Python. Both
are supposed to be one engine in two languages, so this runs the whole pinned
corpus through both and compares the canonical form of every message, then the
hash of the whole run. It prints both hashes whether they agree or not, and exits
non-zero when they do not.

    python3 engine_check.py

Needs node on PATH. If node is missing the check exits 2 rather than pretending.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chhanni  # noqa: E402

CORPUS = os.path.join(HERE, "data", "corpus.json")
POLICIES = os.path.join(HERE, "data", "dmarc-policies.json")
ENGINE = os.path.join(HERE, "engine.js")

NODE = r"""
const fs = require("fs");
const crypto = require("crypto");
const engine = require(process.argv[1]);
const corpus = JSON.parse(fs.readFileSync(process.argv[2], "utf8"));
const policyDoc = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));
const policies = policyDoc.domains || policyDoc;
const figures = engine.corpusFigures(corpus.messages, policies);
const canon = engine.canonical(figures);
process.stdout.write(JSON.stringify({
  messages: figures.length,
  sha256: crypto.createHash("sha256").update(canon, "utf8").digest("hex"),
  figures: figures
}));
"""


def main():
    if not shutil.which("node"):
        print("node is not on PATH, so the browser engine was not checked", file=sys.stderr)
        return 2

    corpus = json.load(open(CORPUS, encoding="utf-8"))
    policies = chhanni.load_policies()
    figures = chhanni.corpus_figures(corpus["messages"], policies)
    canon = json.dumps(figures, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    py = hashlib.sha256(canon.encode("utf-8")).hexdigest()

    out = subprocess.run(["node", "-e", NODE, ENGINE, CORPUS, POLICIES],
                         capture_output=True, text=True, check=True)
    js = json.loads(out.stdout)

    print(f"python  {py}  ({len(figures)} messages)")
    print(f"browser {js['sha256']}  ({js['messages']} messages)")
    if py != js["sha256"] or len(figures) != js["messages"]:
        print("the two engines DISAGREE", file=sys.stderr)
        shown = 0
        for i, (a, b) in enumerate(zip(figures, js["figures"])):
            if json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True):
                continue
            diff = {k: [a.get(k), b.get(k)] for k in sorted(set(a) | set(b))
                    if json.dumps(a.get(k), sort_keys=True) != json.dumps(b.get(k), sort_keys=True)}
            print("message %d differs on %s" % (i, ", ".join(diff)), file=sys.stderr)
            print("  python  " + json.dumps({k: v[0] for k, v in diff.items()}, sort_keys=True)[:400], file=sys.stderr)
            print("  browser " + json.dumps({k: v[1] for k, v in diff.items()}, sort_keys=True)[:400], file=sys.stderr)
            shown += 1
            if shown >= 5:
                break
        return 1
    print("the two engines agree, message for message")
    return 0


if __name__ == "__main__":
    sys.exit(main())
