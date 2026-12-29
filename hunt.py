#!/usr/bin/env python3
"""hunt.py - the counter-example hunt over the pinned corpus.

The tool is only worth building if the thing it looks for actually occurs. This
searches the corpus for the cases chhanni claims to catch, prints them with enough
identity to cite, and reports honestly when a case does not occur.

    python3 hunt.py            # every case, with examples
    python3 hunt.py --json     # the same, machine-readable
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chhanni  # noqa: E402

CORPUS = os.path.join(HERE, "data", "corpus.json")


def identity(headers, index):
    return {
        "index": index,
        "message_id": (headers.get("message-id") or [""])[0][:90],
        "date": (headers.get("date") or [""])[0],
        "from": (headers.get("from") or [""])[0][:80],
        "subject": (headers.get("subject") or [""])[0][:90],
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    corpus = json.load(open(CORPUS, encoding="utf-8"))
    policies = chhanni.load_policies()
    messages = corpus["messages"]

    cases = {
        "pass_without_from": [],   # a dkim=pass whose signatures all omit From from h=
        "pass_but_misaligned": [],  # a dkim=pass whose d= does not align with the From domain
        "pass_on_unenforced": [],   # a pass from a domain whose DMARC is p=none or absent
        "length_limit": [],
        "weak_hash": [],
        "spf_misaligned": [],
    }

    for index, headers in enumerate(messages):
        result = chhanni.analyse(headers, policies)
        ids = {f["id"] for f in result["findings"]}
        passing = [v for v in result["verdicts"] if v["method"] == "dkim" and v["result"] == "pass"]
        row = dict(identity(headers, index))
        row.update({
            "from_domain": result["from_domain"],
            "policy": (result["policy"] or {}).get("policy"),
            "signatures": [{k: s[k] for k in ("domain", "algorithm", "covers_from", "length_limit")}
                           for s in result["signatures"]],
            "findings": [f["id"] for f in result["findings"]],
            "headline": result["headline"],
        })
        if passing and result["signatures"] and not any(s["covers_from"] for s in result["signatures"]):
            cases["pass_without_from"].append(row)
        if passing and not result["aligned"]:
            cases["pass_but_misaligned"].append(row)
        if passing and (row["policy"] in (None, "none")):
            cases["pass_on_unenforced"].append(row)
        if "length-limit" in ids:
            cases["length_limit"].append(row)
        if "weak-hash" in ids:
            cases["weak_hash"].append(row)
        if "spf-misaligned" in ids:
            cases["spf_misaligned"].append(row)

    summary = {k: len(v) for k, v in cases.items()}
    if args.json:
        print(json.dumps({"messages": len(messages), "counts": summary, "cases": cases}, indent=2))
        return 0

    print(f"{len(messages)} messages in the pinned corpus")
    for name, rows in cases.items():
        print(f"{name:<22} {len(rows)}")
        for row in rows[:4]:
            print(f"    {row['date'][:31]:<31} {row['from'][:44]:<44} d={','.join(s['domain'] for s in row['signatures'])[:34]:<34} policy={row['policy']}")
            print(f"      h covers From: {[s['covers_from'] for s in row['signatures']]}  subject: {row['subject'][:60]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
