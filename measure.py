#!/usr/bin/env python3
"""measure.py - what chhanni finds in the pinned corpus, and whether it repeats.

Writes results/measurement.json, which is the only source the page renders its
numbers from. Everything here is computed from data/corpus.json and
data/dmarc-policies.json, both of which name the bytes they came from.

    python3 measure.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chhanni  # noqa: E402

CORPUS = os.path.join(HERE, "data", "corpus.json")
POLICIES = os.path.join(HERE, "data", "dmarc-policies.json")
ATTEMPTS = os.path.join(HERE, "parts", "attempts.json")
COMPARISON = os.path.join(HERE, "results", "comparison.json")
OUT = os.path.join(HERE, "results", "measurement.json")


def policy_summary(messages, policies):
    """The sender domains in the corpus, by the policy they publish."""
    domains = {}
    for m in messages:
        result = chhanni.analyse(m, policies)
        d = result["from_domain"]
        if not d:
            continue
        entry = domains.setdefault(d, {"messages": 0, "policy": (result["policy"] or {}).get("policy")})
        entry["messages"] += 1
    by_policy = {}
    for d, info in domains.items():
        key = info["policy"] or "no DMARC record"
        by_policy[key] = by_policy.get(key, 0) + 1
    return {
        "domains": len(domains),
        "domains_by_policy": by_policy,
        "top_senders": sorted(({"domain": d, "messages": v["messages"], "policy": v["policy"] or "none published"}
                               for d, v in domains.items()), key=lambda r: -r["messages"])[:12],
    }


def main():
    started = time.time()
    corpus = json.load(open(CORPUS, encoding="utf-8"))
    policies = chhanni.load_policies()
    messages = corpus["messages"]

    first = chhanni.measure()
    second = chhanni.measure()
    figures = chhanni.corpus_figures(messages, policies)
    canon = json.dumps(figures, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    attempts = {"attempts": []}
    if os.path.exists(ATTEMPTS):
        attempts = json.load(open(ATTEMPTS, encoding="utf-8"))
    comparison = json.load(open(COMPARISON, encoding="utf-8")) if os.path.exists(COMPARISON) else None

    doc = {
        "tool": {"name": "chhanni", "version": chhanni.VERSION},
        "corpus": first["corpus"],
        "headline": first["headline"],
        "findings_by_id": first["findings_by_id"],
        "senders": policy_summary(messages, policies),
        "engine": {
            "sha256": hashlib.sha256(canon.encode("utf-8")).hexdigest(),
            "messages": len(figures),
            "note": ("sha256 of the canonical analysis of every message in the corpus, so the browser engine can "
                     "prove it read the same 2,328 messages the same way"),
        },
        "attempts": attempts.get("attempts", []),
        "comparison": {
            "tools": [{"name": t["name"], "url": t["url"], "printed_the_policy":
                       any(v.get("comparable") and v.get("check", "").startswith("DMARC") for v in t["verdicts"])}
                      for t in (comparison or {}).get("tools", [])],
            "what_this_supports": (comparison or {}).get("what_this_supports"),
        },
        "measurement": {
            "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "determinism": {
                "runs": 2,
                "identical": json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True),
            },
            "elapsed_s": round(time.time() - started, 2),
        },
        "files": {
            "corpus_sha256": hashlib.sha256(open(CORPUS, "rb").read()).hexdigest(),
            "policies_sha256": hashlib.sha256(open(POLICIES, "rb").read()).hexdigest(),
        },
    }
    doc["report_sha256"] = hashlib.sha256(
        json.dumps({k: v for k, v in doc.items() if k != "measurement"}, sort_keys=True,
                   separators=(",", ":")).encode("utf-8")).hexdigest()

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2)
        fh.write("\n")

    h = doc["headline"]
    print(f"{h['messages']} messages from {len(doc['corpus']['sources'])} lists, "
          f"{doc['corpus']['mbox_bytes']:,} bytes of mbox")
    print(f"signature present {h['with_dkim_signature']}, pass recorded {h['dkim_pass_recorded']}, "
          f"covers From {h['signature_covers_from']}, aligned {h['aligned_with_from']}")
    print("findings: " + ", ".join(f"{k} {v}" for k, v in sorted(doc["findings_by_id"].items(), key=lambda kv: -kv[1])))
    print(f"senders: {doc['senders']['domains']} domains, " +
          ", ".join(f"{k} {v}" for k, v in sorted(doc["senders"]["domains_by_policy"].items(), key=lambda kv: -kv[1])))
    print(f"engine {doc['engine']['sha256'][:16]}...  report {doc['report_sha256'][:16]}...")
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
