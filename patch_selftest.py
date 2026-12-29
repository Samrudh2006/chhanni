#!/usr/bin/env python3
"""patch_selftest.py - add chhanni.py's selftest and wire it into the CLI."""

SELFTEST = '''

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
    check("unfold a folded header", unfold("h=from:to:\\n  subject"), "h=from:to: subject")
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
'''


def main():
    path = "chhanni.py"
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    if "def selftest(" not in text:
        text = text.rstrip("\n") + "\n" + SELFTEST
    old = '    print("selftest: not written yet")\n    return 2'
    assert old in text, "the selftest stub is not where it was"
    text = text.replace(old, "    return selftest()")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("selftest added and wired")


if __name__ == "__main__":
    main()
