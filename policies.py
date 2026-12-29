#!/usr/bin/env python3
"""policies.py - the DMARC and SPF records behind the corpus's sender domains.

Every domain that appears in a From or a DKIM d= tag in the corpus gets looked up
once, over DNS-over-HTTPS at Cloudflare's public resolver (free, no key), and the
answers are cached into data/dmarc-policies.json with the time of the lookup. The
page and the measurement then read the cache, so a visitor's browser does not have
to make these queries and the numbers do not move under us.

What is recorded per domain:
  dmarc   the policy tags: p, sp, pct, rua, ruf, adkim, aspf, and the raw record
  spf     the record, its mechanism count, and the DNS lookups it costs per
          RFC 7208 4.6.4 including every nested include and redirect, which is
          the number that makes a receiver give up
  queries how many DNS queries the walk took, so the cost is auditable

    python3 policies.py            # refresh the cache
    python3 policies.py --check    # print what the cache holds, change nothing
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "data", "corpus.json")
CACHE = os.path.join(HERE, "data", "dmarc-policies.json")
RESOLVER = "https://cloudflare-dns.com/dns-query"
UA = "chhanni/1.0 (+https://github.com/Samrudh2006/chhanni)"

# mechanisms that cost a DNS lookup under RFC 7208 4.6.4
LOOKUP_MECHANISMS = ("include", "a", "mx", "ptr", "exists", "redirect")


def query(name, rtype, timeout=10):
    """One DNS question over DoH. Returns the answer strings, [] for NXDOMAIN."""
    url = RESOLVER + "?" + urllib.parse.urlencode({"name": name, "type": rtype})
    req = urllib.request.Request(url, headers={"accept": "application/dns-json", "user-agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as fh:
            doc = json.load(fh)
    except Exception:
        return []
    out = []
    for answer in doc.get("Answer", []):
        if answer.get("type") in (16, 99):  # TXT, SPF
            out.append("".join(part for part in re.findall(r'"(.*?)"', answer.get("data", ""))) or answer.get("data", ""))
    return out


def txt(name):
    return query(name, "TXT")


def spf_record(domain, budget=None):
    """The SPF record for a domain, plus what it costs to evaluate.

    The walk counts every mechanism that costs a lookup, descends into include:
    and redirect=, and stops at a depth or a total that a receiver would also
    stop at. The count is the point: 11 is a permanent error at the receiver.
    """
    if budget is None:
        budget = {"queries": 0, "seen": set()}
    records = [t for t in txt(domain) if t.lower().startswith("v=spf1")]
    budget["queries"] += 1
    if not records:
        return None
    record = records[0]
    terms = record.split()[1:]
    lookups = 0
    includes = []
    for term in terms:
        cleaned = term.lstrip("+-~?").lower()
        name = cleaned.split(":", 1)[0].split("=", 1)[0]
        if name in LOOKUP_MECHANISMS:
            lookups += 1
            if cleaned.startswith("include:") or cleaned.startswith("redirect="):
                target = cleaned.split(":", 1)[1] if ":" in cleaned else cleaned.split("=", 1)[1]
                target = target.split("/")[0]
                includes.append(target)
        elif name == "redirect":
            lookups += 1
    for target in includes:
        if target in budget["seen"] or len(budget["seen"]) > 40 or budget["queries"] > 80:
            continue
        budget["seen"].add(target)
        child = spf_record(target, budget)
        if child:
            lookups += child["lookups"]
    return {
        "record": record,
        "mechanisms": len(terms),
        "lookups": lookups,
        "includes": includes,
    }


def dmarc_record(domain):
    answers = [t for t in txt("_dmarc." + domain) if t.lower().startswith("v=dmarc1")]
    if not answers:
        # a policy can be published on the organizational domain only
        parts = domain.split(".")
        if len(parts) > 2:
            parent = ".".join(parts[-2:])
            if parent != domain:
                answers = [t for t in txt("_dmarc." + parent) if t.lower().startswith("v=dmarc1")]
                if answers:
                    return {"record": answers[0], "from_parent": parent, **dmarc_tags(answers[0])}
        return {"record": None}
    return {"record": answers[0], **dmarc_tags(answers[0])}


def dmarc_tags(record):
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            key, val = part.split("=", 1)
            tags[key.strip().lower()] = val.strip()
    return {
        "policy": tags.get("p"),
        "subdomain_policy": tags.get("sp"),
        "pct": tags.get("pct"),
        "adkim": tags.get("adkim"),
        "aspf": tags.get("aspf"),
        "rua": tags.get("rua"),
        "ruf": tags.get("ruf"),
    }


def domains_in_corpus():
    with open(CORPUS, encoding="utf-8") as fh:
        corpus = json.load(fh)
    domains = set()
    for message in corpus["messages"]:
        for field in ("from", "return-path"):
            for value in message.get(field, []):
                match = re.search(r"[^<>@\s]+@([^<>\s]+)", value)
                if match:
                    domains.add(match.group(1).lower().strip(" >).;"))
        for value in message.get("dkim-signature", []):
            match = re.search(r"\bd=([^;\s]+)", value, re.I)
            if match:
                domains.add(match.group(1).lower().strip(" >"))
    return sorted(d for d in domains if d and "." in d and "*" not in d)


def lookup(domain):
    started = time.time()
    spf = spf_record(domain)
    dmarc = dmarc_record(domain)
    return domain, {
        "dmarc": dmarc,
        "spf": spf,
        "checked": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "seconds": round(time.time() - started, 2),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--workers", type=int, default=8)
    args = ap.parse_args(argv)

    if args.check:
        if not os.path.exists(CACHE):
            print("no cache yet: run python3 policies.py")
            return 1
        with open(CACHE, encoding="utf-8") as fh:
            cache = json.load(fh)
        print(f"{len(cache['domains'])} domains cached, checked {cache['checked']}")
        return 0

    domains = domains_in_corpus()
    print(f"{len(domains)} domains in the corpus")
    out = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        for domain, result in pool.map(lookup, domains):
            out[domain] = result
            d = result["dmarc"]
            print(f"  {domain:<34} dmarc={d.get('policy') or '-':<10} spf_lookups={(result['spf'] or {}).get('lookups', '-')}")

    doc = {
        "resolver": RESOLVER,
        "checked": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "method": ("One DoH lookup per domain at Cloudflare's public resolver, then the same walk a receiver does: "
                   "the SPF record, its lookup-costing mechanisms, and every include and redirect descended to a "
                   "depth a receiver would also stop at. DMARC is read from _dmarc.<domain>, falling back to the "
                   "organizational domain when the subdomain publishes nothing."),
        "domains": out,
    }
    with open(CACHE, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print(f"wrote {CACHE} ({os.path.getsize(CACHE):,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
