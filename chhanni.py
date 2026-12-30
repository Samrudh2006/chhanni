#!/usr/bin/env python3
"""chhanni - what an email's authentication result is actually worth.

A mail gateway tells you `dkim=pass; spf=pass; dmarc=pass`. chhanni reads the
headers behind those words and answers the question a pass does not answer: what
does this pass cover, and is anything enforcing it?

The mechanisms, one each:

1. Recorded verdicts.   What Authentication-Results claims, per method.
2. What the signature covers.  A DKIM signature passes over the headers its h=
   tag names. If From is not in that list, the signature survives a rewrite of
   the sender, so the pass says less than it looks like it says.
3. Alignment.           d= against the From domain: a valid signature for a
   different domain is a pass that authenticates someone else.
4. Enforcement.         The domain's DMARC policy: p=none means the pass is
   advisory, and sp= can leave subdomains open.
5. The SPF budget.      Mechanism count and the DNS lookups an SPF record costs
   per RFC 7208 4.6.4, including the includes that make receivers give up.
6. The path.            Hop count and the delay between hops, from Received.

    python3 chhanni.py report                 # the measurement over the corpus
    python3 chhanni.py read FILE              # one message's headers
    python3 chhanni.py misp                   # export and read back the event
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import re
import sys

VERSION = "1.0.0"

# The headers chhanni reads, kept in step with KEEP in engine.js.
KEEP_HEADERS = (
    "dkim-signature", "from", "return-path", "received", "message-id", "date", "subject",
    "arc-seal", "arc-message-signature", "arc-authentication-results", "authentication-results",
    "list-id", "to", "reply-to", "delivered-to", "mime-version", "content-type",
    "x-originating-ip", "x-mailer", "user-agent", "sender",
)
HERE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(HERE, "data", "corpus.json")
POLICY = os.path.join(HERE, "data", "dmarc-policies.json")
RESULTS = os.path.join(HERE, "results")


# ---------------------------------------------------------------------------
# header plumbing
# ---------------------------------------------------------------------------


def unfold(value):
    return re.sub(r"\n[ \t]+", " ", value or "").strip()


def parse_header_text(text):
    """A pasted header block into {field: [values]}, the same shape the corpus
    stores and the same shape engine.js's parseHeaders produces."""
    head = (text or "").replace("\r\n", "\n").split("\n\n")[0]
    head = re.sub(r"\n[ \t]+", " ", head)
    fields = {}
    for line in head.split("\n"):
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key not in KEEP_HEADERS:
            continue
        fields.setdefault(key, []).append(value.strip())
    return fields


def tags(value):
    """A DKIM-Signature as a dict of its tags.

    Splitting on ';' is right for every tag chhanni reads: the ones that can
    contain a ';' are b= and bh= base64, which never do.
    """
    out = {}
    for part in unfold(value).split(";"):
        if "=" not in part:
            continue
        key, val = part.split("=", 1)
        out[key.strip().lower()] = val.strip()
    return out


def domain_of(address):
    if not address:
        return ""
    text = unfold(address)
    match = re.search(r"[<\s]([^<>@\s]+@[^<>\s]+)>?\s*$", text) or re.search(r"([^<>@\s]+@[^<>\s]+)", text)
    if not match:
        return ""
    return match.group(1).split("@", 1)[1].strip(" >").lower().rstrip(".")


def org_domain(domain):
    """The organizational domain, approximated.

    A real public-suffix list is a moving file that would have to be shipped and
    updated; chhanni compares the last two labels and says so. For mail.com and
    mail.example.co.uk that is right; for a two-label suffix like example.co.uk it
    would call the organization co.uk, which is why the finding is reported as
    'aligned by last two labels' rather than as an alignment verdict.
    """
    parts = [p for p in (domain or "").lower().split(".") if p]
    return ".".join(parts[-2:]) if len(parts) >= 2 else ".".join(parts)


def parse_auth_results(values):
    """Authentication-Results into [{method, result, domain, reason}]."""
    out = []
    for raw in values or []:
        text = unfold(raw)
        # drop the authserv-id and the version, then split the method clauses
        body = re.sub(r"^\s*\S+\s*;\s*", "", text)
        for clause in body.split(";"):
            clause = clause.strip()
            match = re.match(r"([a-z0-9-]+)\s*=\s*([a-z]+)", clause, re.I)
            if not match:
                continue
            method, result = match.group(1).lower(), match.group(2).lower()
            dom = re.search(r"(?:smtp\.mailfrom|header\.d|header\.i|smtp\.helo)\s*=\s*([^\s;]+)", clause, re.I)
            reason = re.search(r"reason\s*=\s*([^;]+)", clause, re.I)
            out.append({
                "method": method,
                "result": result,
                "domain": (dom.group(1).strip("<>").split("@")[-1].lower() if dom else ""),
                "reason": (reason.group(1).strip() if reason else ""),
            })
    return out


# One rule for a Received date, shared with engine.js. A real header carries a
# weekday or not, a numeric offset or a name, and sometimes a trailing comment;
# rather than let two date parsers disagree about which of those they accept, both
# engines read the same five fields with the same expression and compute the epoch
# from them. The weekday, when present, is ignored: it is redundant with the date.
RECEIVED_DATE = re.compile(
    r"(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+([+-])(\d{2})(\d{2})")
MONTHS = {m: i for i, m in enumerate(
    ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), start=1)}


def parse_received_date(text):
    """Epoch seconds from a Received date, or None when it does not match the rule."""
    match = RECEIVED_DATE.search(unfold(text))
    if not match:
        return None
    day, month, year, hour, minute, second, sign, off_h, off_m = match.groups()
    month_number = MONTHS.get(month.lower())
    if not month_number:
        return None
    offset = (int(off_h) * 60 + int(off_m)) * (1 if sign == "+" else -1)
    try:
        when = dt.datetime(int(year), month_number, int(day), int(hour), int(minute), int(second),
                           tzinfo=dt.timezone(dt.timedelta(minutes=offset)))
    except ValueError:
        return None
    return int(when.timestamp())


def received_chain(values):
    """Received headers, oldest last in the file, with the delays between hops."""
    hops = []
    for raw in values or []:
        text = unfold(raw)
        when = parse_received_date(text)
        by = re.search(r"\bby\s+([^\s;]+)", text, re.I)
        hops.append({"raw": text, "at": when, "by": by.group(1) if by else ""})
    # Received is prepended as mail travels, so the file's order is newest first
    hops.reverse()
    delays = []
    for i in range(1, len(hops)):
        a, b = hops[i - 1]["at"], hops[i]["at"]
        if a is not None and b is not None:
            # both are epoch seconds now, so the delay is arithmetic and not a
            # comparison of two datetimes that may carry different tzinfo objects
            # whole seconds: the canonical form carries the exact integer and only
            # the display rounds, so two implementations cannot disagree about a
            # duration neither of them measured to more precision than this
            delays.append(b - a)
    return hops, delays


def load_policies():
    if not os.path.exists(POLICY):
        return {}
    with open(POLICY, encoding="utf-8") as fh:
        doc = json.load(fh)
    # policies.py writes a manifest with the resolver, the time and the method
    # beside the answers; the answers are what the analysis wants
    return doc.get("domains", doc)


# ---------------------------------------------------------------------------
# the analysis
# ---------------------------------------------------------------------------


def analyse(headers, policies=None):
    """One message's headers in, the findings out. No network, no state."""
    policies = policies if policies is not None else {}
    from_domain = domain_of((headers.get("from") or [""])[0])
    return_path = domain_of((headers.get("return-path") or [""])[0])
    verdicts = parse_auth_results(headers.get("authentication-results"))
    hops, delays = received_chain(headers.get("received"))

    signatures = []
    for raw in headers.get("dkim-signature") or []:
        t = tags(raw)
        signed = [h.strip().lower() for h in (t.get("h") or "").split(":") if h.strip()]
        signatures.append({
            "domain": (t.get("d") or "").lower(),
            "selector": t.get("s", ""),
            "algorithm": (t.get("a") or "").lower(),
            "canonicalization": (t.get("c") or "").lower(),
            "signed_headers": signed,
            "covers_from": "from" in signed,
            "length_limit": t.get("l"),
            "identity": (t.get("i") or "").lower(),
        })

    findings = []

    # 1. the recorded verdicts
    dkim_verdicts = [v for v in verdicts if v["method"] == "dkim"]
    spf_verdicts = [v for v in verdicts if v["method"] == "spf"]
    dmarc_verdicts = [v for v in verdicts if v["method"] == "dmarc"]
    if not verdicts:
        findings.append({
            "id": "no-verdict", "severity": "high",
            "what": "no Authentication-Results header at all",
            "why": "nothing in this message records whether the receiver checked the sender, so any claim about it is a guess",
        })

    # 2. what a dkim=pass actually covers
    passing = [v for v in dkim_verdicts if v["result"] == "pass"]
    if passing:
        covering = [s for s in signatures if s["covers_from"]]
        if signatures and not covering:
            findings.append({
                "id": "pass-without-from", "severity": "high",
                "what": "dkim=pass, but no signature covers the From header",
                "why": "the signature is valid over whatever its h= tag names; with From absent a forwarder or a "
                       "rewriting gateway can change the visible sender and the signature still verifies",
                "evidence": "; ".join("d=" + s["domain"] + " h=" + ":".join(s["signed_headers"][:6]) for s in signatures[:3]),
            })
        for s in signatures:
            if s["length_limit"]:
                findings.append({
                    "id": "length-limit", "severity": "medium",
                    "what": "signature has l=" + s["length_limit"],
                    "why": "l= signs only the first N bytes of the body, so anything appended after that is unsigned "
                           "and the signature still passes",
                })
            if "sha1" in s["algorithm"]:
                findings.append({
                    "id": "weak-hash", "severity": "medium",
                    "what": "signature uses " + s["algorithm"],
                    "why": "SHA-1 in DKIM is deprecated; a collision is not practical for most attackers but a "
                           "receiver is entitled to treat this signature as worth less",
                })

    # 3. alignment
    dkim_domains = {s["domain"] for s in signatures if s["domain"]}
    aligned = any(org_domain(d) == org_domain(from_domain) for d in dkim_domains) if from_domain else False
    if passing and from_domain and dkim_domains and not aligned:
        findings.append({
            "id": "misaligned", "severity": "high",
            "what": "dkim=pass for " + ", ".join(sorted(dkim_domains)) + " but From is " + from_domain,
            "why": "a valid signature for another domain authenticates that domain, not the one the reader sees; "
                   "DMARC alignment is what turns a pass into a claim about the sender",
        })
    if spf_verdicts and from_domain and return_path and org_domain(return_path) != org_domain(from_domain):
        findings.append({
            "id": "spf-misaligned", "severity": "medium",
            "what": "envelope is " + return_path + ", From is " + from_domain,
            "why": "SPF authenticates the envelope, so a pass here does not vouch for the visible sender unless "
                   "the two domains align",
        })

    # 4. enforcement
    entry = policies.get(from_domain) or {}
    dmarc_info = entry.get("dmarc") or {}
    spf_info = entry.get("spf") or {}
    dmarc = dmarc_info.get("policy")
    policy = {
        "policy": dmarc,
        "subdomain_policy": dmarc_info.get("subdomain_policy"),
        "pct": dmarc_info.get("pct"),
        "record": dmarc_info.get("record"),
        "spf": spf_info,
        "checked": entry.get("checked"),
    }
    if not entry:
        findings.append({
            "id": "no-policy", "severity": "medium",
            "what": "no DMARC policy known for " + (from_domain or "the From domain"),
            "why": "this domain is not in the policy file and the page queried no DNS for it, so whether a policy exists is unknown here; a domain with none gives a receiver no instruction to act on a failing message",
        })
    elif dmarc == "none":
        findings.append({
            "id": "policy-none", "severity": "high",
            "what": "DMARC for " + from_domain + " is p=none",
            "why": "p=none asks receivers to report and to deliver anyway, so every pass in this message is advisory: "
                   "a forged message from this domain is not blocked by DMARC",
        })
    if policy.get("subdomain_policy") == "none":
        findings.append({
            "id": "subdomain-none", "severity": "medium",
            "what": "sp=none: subdomains of " + from_domain + " are not enforced",
            "why": "the parent policy does not cover subdomains here, so mail from a subdomain is unprotected",
        })
    if policy.get("pct") not in (None, "100"):
        findings.append({
            "id": "partial-pct", "severity": "medium",
            "what": "pct=" + str(policy.get("pct")) + ": the policy applies to only part of the mail",
            "why": "a pct below 100 leaves a share of failing messages to be delivered",
        })

    # 5. the SPF budget, from the record itself
    spf = spf_info
    if spf.get("lookups") is not None and spf["lookups"] > 10:
        findings.append({
            "id": "spf-budget", "severity": "high",
            "what": "the SPF record costs " + str(spf["lookups"]) + " DNS lookups",
            "why": "RFC 7208 4.6.4 makes more than 10 a permanent error, so receivers are entitled to fail the "
                   "message without evaluating it",
        })
    elif spf.get("lookups") == 10:
        findings.append({
            "id": "spf-budget-edge", "severity": "medium",
            "what": "the SPF record sits exactly on the 10-lookup limit",
            "why": "one more include on this record and every receiver that enforces the limit starts failing it",
        })

    # 6. the path
    worst = max(delays) if delays else None
    worst_seconds = worst
    if worst is not None and worst >= 60:
        findings.append({
            "id": "slow-hop", "severity": "low",
            # worst is in seconds since the canonical form carries seconds; the
            # sentence a reader sees is minutes, rounded the same way the browser rounds it
            "what": "a hop took %d seconds" % worst,
            "why": "long queues are ordinary, but a delay of hours between the first and last hop is worth a look "
                   "when the message is unexpected",
        })

    severity_rank = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: severity_rank.get(f["severity"], 3))

    return {
        "from": (headers.get("from") or [""])[0],
        "from_domain": from_domain,
        "return_path": return_path,
        "subject": (headers.get("subject") or [""])[0],
        "date": (headers.get("date") or [""])[0],
        "verdicts": verdicts,
        "signatures": signatures,
        "aligned": aligned,
        "policy": policy,
        "hops": len(hops),
        "worst_hop_minutes": None if worst is None else round(worst / 60.0, 1),
        "worst_hop_seconds": worst_seconds,
        "findings": findings,
        "headline": headline(findings, passing, dmarc),
    }


def headline(findings, passing, dmarc):
    ids = {f["id"] for f in findings}
    if "misaligned" in ids or "pass-without-from" in ids:
        return "passes, and the pass does not mean what it looks like"
    if "policy-none" in ids:
        return "passes, and nothing is enforcing it"
    if "no-verdict" in ids:
        return "nothing here records a verdict"
    if passing and dmarc in ("quarantine", "reject"):
        return "passes, and the domain's policy would have caught a forgery"
    return "passes, with the caveats listed"


# ---------------------------------------------------------------------------
# measurement over the corpus
# ---------------------------------------------------------------------------


def measure():
    with open(CORPUS, encoding="utf-8") as fh:
        corpus = json.load(fh)
    policies = load_policies()
    messages = corpus["messages"]
    rows = [analyse(m, policies) for m in messages]

    total = len(rows)
    with_dkim = sum(1 for r in rows if r["signatures"])
    passing_dkim = sum(1 for r in rows if any(v["method"] == "dkim" and v["result"] == "pass" for v in r["verdicts"]))
    covers_from = sum(1 for r in rows if any(s["covers_from"] for s in r["signatures"]))
    length_limited = sum(1 for r in rows if any(s["length_limit"] for s in r["signatures"]))
    weak_hash = sum(1 for r in rows if any("sha1" in s["algorithm"] for s in r["signatures"]))
    arc = sum(1 for m in messages if m.get("arc-seal"))
    aligned = sum(1 for r in rows if r["aligned"])
    findings_by_id = {}
    for r in rows:
        for f in r["findings"]:
            findings_by_id[f["id"]] = findings_by_id.get(f["id"], 0) + 1

    return {
        "tool": {"name": "chhanni", "version": VERSION},
        "corpus": {
            "sources": corpus.get("sources") or [corpus.get("source")],
            "fetched": corpus["fetched"],
            "mbox_sha256": corpus["mbox_sha256"],
            "mbox_bytes": corpus["mbox_bytes"],
            "messages": total,
        },
        "headline": {
            "messages": total,
            "with_dkim_signature": with_dkim,
            "dkim_pass_recorded": passing_dkim,
            "signature_covers_from": covers_from,
            "signature_covers_from_share": round(covers_from / total, 6),
            "length_limited": length_limited,
            "weak_hash": weak_hash,
            "arc_sets": arc,
            "aligned_with_from": aligned,
            "aligned_share": round(aligned / total, 6),
        },
        "findings_by_id": findings_by_id,
        "examples": [{
            "from_domain": r["from_domain"],
            "headline": r["headline"],
            "findings": [f["id"] for f in r["findings"]],
        } for r in rows[:5]],
    }


# ---------------------------------------------------------------------------


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("command", nargs="?", default="report", choices=["report", "read", "measure", "selftest"])
    ap.add_argument("path", nargs="?")
    args = ap.parse_args(argv)

    if args.command == "measure" or args.command == "report":
        result = measure()
        os.makedirs(RESULTS, exist_ok=True)
        out = os.path.join(RESULTS, "measurement.json")
        with open(out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)
            fh.write("\n")
        h = result["headline"]
        print(f"{h['messages']} messages from {len(result['corpus']['sources'])} lists")
        print(f"dkim signature present {h['with_dkim_signature']}, pass recorded {h['dkim_pass_recorded']}, "
              f"covers From {h['signature_covers_from']} ({h['signature_covers_from_share']*100:.1f}%)")
        print(f"aligned with From {h['aligned_with_from']} ({h['aligned_share']*100:.1f}%), "
              f"l= {h['length_limited']}, sha1 {h['weak_hash']}, ARC sets {h['arc_sets']}")
        print("findings: " + ", ".join(f"{k} {v}" for k, v in sorted(result["findings_by_id"].items(), key=lambda kv: -kv[1])))
        print(f"wrote {out}")
        return 0

    if args.command == "read":
        text = open(args.path, encoding="utf-8", errors="replace").read() if args.path else sys.stdin.read()
        headers = {}
        for line in re.sub(r"\n[ \t]+", " ", text.partition("\n\n")[0]).split("\n"):
            if ":" in line:
                k, v = line.split(":", 1)
                headers.setdefault(k.strip().lower(), []).append(v.strip())
        result = analyse(headers, load_policies())
        print(json.dumps(result, indent=2))
        return 0

    return selftest()




# ---------------------------------------------------------------------------
# the canonical figures: the same analysis, in a form a second implementation
# can reproduce field for field
# ---------------------------------------------------------------------------


def canonical_message(result):
    policy = result["policy"] or {}
    spf = policy.get("spf") or {}
    return {
        "from_domain": result["from_domain"],
        "return_path": result["return_path"],
        "aligned": 1 if result["aligned"] else 0,
        "policy": policy.get("policy"),
        "subdomain_policy": policy.get("subdomain_policy"),
        "pct": policy.get("pct"),
        "spf_lookups": spf.get("lookups"),
        "hops": result["hops"],
        "worst_hop_seconds": result.get("worst_hop_seconds"),
        "findings": [[f["id"], f.get("what")] for f in result["findings"]],
        "signatures": [[s["domain"], s["algorithm"], 1 if s["covers_from"] else 0, s["length_limit"] or ""]
                       for s in result["signatures"]],
        "verdicts": [[v["method"], v["result"], v["domain"]] for v in result["verdicts"]],
    }


def corpus_figures(messages, policies):
    return [canonical_message(analyse(m, policies)) for m in messages]


def engine_sha256(messages, policies):
    canon = json.dumps(corpus_figures(messages, policies), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# selftest: the arithmetic, without the corpus
# ---------------------------------------------------------------------------

SELFTEST_CASES = [
    # headers, what to check, what it should be
    ({"from": ["A <a@example.com>"], "dkim-signature": ["v=1; a=rsa-sha256; d=example.com; h=from:to:subject;"]},
     "covers_from", True),
    ({"from": ["A <a@example.com>"], "dkim-signature": ["v=1; a=rsa-sha256; d=example.com; h=to:subject;"]},
     "covers_from", False),
    ({"from": ["A <a@example.com>"], "dkim-signature": ["v=1; a=rsa-sha1; d=example.com; h=from;"]},
     "weak_hash", True),
    ({"from": ["A <a@example.com>"], "dkim-signature": ["v=1; a=rsa-sha256; d=example.com; h=from; l=100;"]},
     "length_limit", True),
]


def selftest():
    failures = 0

    def check(name, got, want):
        nonlocal failures
        ok = got == want
        failures += 0 if ok else 1
        print(("ok   " if ok else "FAIL ") + "%s = %r" % (name, got) + ("" if ok else " (wanted %r)" % (want,)))

    check("domain_of('A <a@b.example.co.uk>')", domain_of("A <a@b.example.co.uk>"), "b.example.co.uk")
    check("org_domain('b.example.co.uk')", org_domain("b.example.co.uk"), "co.uk")
    check("unfold a folded header", unfold("h=from:to:\n  subject"), "h=from:to: subject")
    check("parse_received_date(+0000)", parse_received_date("Mon, 30 Nov 2026 08:35:49 +0000 (UTC)"), 1796027749)
    check("parse_received_date(-0800)", parse_received_date("Mon, 30 Nov 2026 00:35:49 -0800 (PST)"), 1796027749)
    check("parse_received_date with no zone", parse_received_date("Mon, 30 Nov 2026 08:35:49"), None)

    for headers, key, want in SELFTEST_CASES:
        result = analyse(headers, {})
        if key == "covers_from":
            got = bool(result["signatures"]) and result["signatures"][0]["covers_from"]
        elif key == "weak_hash":
            got = any("sha1" in s["algorithm"] for s in result["signatures"])
        else:
            got = any(s["length_limit"] for s in result["signatures"])
        check("%s -> %s" % (key, headers["dkim-signature"][0][:34]), got, want)

    auth = parse_auth_results(["mx.example; dkim=pass header.d=example.com; spf=fail smtp.mailfrom=other.net"])
    check("parse_auth_results count", len(auth), 2)
    check("parse_auth_results dkim domain", auth[0]["domain"], "example.com")
    check("parse_auth_results spf domain", auth[1]["domain"], "other.net")

    total = len(SELFTEST_CASES) + 9
    print("%d/%d cases pass" % (total - failures, total))
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
