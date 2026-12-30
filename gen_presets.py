#!/usr/bin/env python3
"""gen_presets.py - the four example messages the workspace offers.

They are real messages from the pinned corpus, not typed examples, and each one
shows a different reading:

  misaligned  a Google-hosted domain signing as gappssmtp.com for a sender whose
              own domain publishes no DMARC at all
  none        a consumer mailbox whose domain publishes p=none
  enforced    an apache.org sender whose domain publishes quarantine
  forged      NOT from the corpus: a header block built to make the h= check fire,
              because no message in a twelve-list Apache corpus can. It is labelled
              synthetic on the page and says why.

Only headers are kept, in the order a mail client prints them, so the file is the
text a visitor would paste.

    python3 gen_presets.py
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import chhanni  # noqa: E402

CORPUS = os.path.join(HERE, "data", "corpus.json")
OUT = os.path.join(HERE, "data", "presets.json")
ORDER = ("return-path", "received", "authentication-results", "dkim-signature", "from", "to",
         "subject", "date", "message-id", "list-id", "mime-version", "content-type")


def block(headers):
    lines = []
    for key in ORDER:
        for value in headers.get(key, []):
            lines.append("%s: %s" % ("-".join(p.capitalize() for p in key.split("-")), value))
    return "\n".join(lines) + "\n"


def pick(messages, policies, wanted):
    for headers in messages:
        result = chhanni.analyse(headers, policies)
        ids = {f["id"] for f in result["findings"]}
        if wanted(ids, result):
            return result, headers
    return None, None


def main():
    corpus = json.load(open(CORPUS, encoding="utf-8"))
    policies = chhanni.load_policies()
    messages = corpus["messages"]

    wanted = [
        ("misaligned", "the gappssmtp message",
         lambda ids, r: "misaligned" in ids),
        ("none", "a gmail sender, p=none",
         lambda ids, r: "policy-none" in ids and r["from_domain"] == "gmail.com"),
        ("enforced", "an apache.org sender, quarantine",
         lambda ids, r: r["from_domain"].endswith("apache.org") and (r["policy"] or {}).get("policy") == "quarantine"),
    ]

    out = {"source": corpus.get("sources"), "presets": {}}
    for name, label, predicate in wanted:
        result, headers = pick(messages, policies, predicate)
        if not result:
            print("no message found for", name)
            continue
        out["presets"][name] = {
            "label": label,
            "headers": block(headers),
            "fingerprint": hashlib.sha256(
                json.dumps(chhanni.canonical_message(result), sort_keys=True, separators=(",", ":"))
                .encode("utf-8")).hexdigest(),
            "expected": {
                "from_domain": result["from_domain"],
                "policy": (result["policy"] or {}).get("policy"),
                "findings": [f["id"] for f in result["findings"]],
                "headline": result["headline"],
            },
        }
        print("%-11s %-30s policy=%-10s findings=%s" % (name, result["from_domain"],
                                                        (result["policy"] or {}).get("policy"),
                                                        ",".join(f["id"] for f in result["findings"])))

    forged = os.path.join(HERE, "data", "forged-headers.txt")
    if os.path.exists(forged):
        text = open(forged, encoding="utf-8").read()
        result = chhanni.analyse(chhanni.parse_header_text(text), chhanni.load_policies())
        out["presets"]["forged"] = {
            "label": "a forged block, From outside the signature",
            "headers": text,
            "synthetic": True,
            "why": ("Synthetic, not corpus: d=mailer.example.net signs only to, subject, date, "
                    "message-id and mime-version, while From is bank.example.com. No message in the "
                    "pinned Apache corpus can show this, because those lists are signed by their own "
                    "domain; the h= check exists for mail that is not."),
            "fingerprint": hashlib.sha256(
                json.dumps(chhanni.canonical_message(result), sort_keys=True, separators=(",", ":"))
                .encode("utf-8")).hexdigest(),
            "expected": {
                "from_domain": result["from_domain"],
                "policy": (result["policy"] or {}).get("policy"),
                "findings": [f["id"] for f in result["findings"]],
                "headline": result["headline"],
            },
        }
        print("%-11s %-30s findings=%s" % ("forged", result["from_domain"],
                                           ",".join(f["id"] for f in result["findings"])))

    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=1)
        fh.write("\n")
    print("wrote", OUT, os.path.getsize(OUT), "bytes")


if __name__ == "__main__":
    main()
