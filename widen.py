#!/usr/bin/env python3
"""widen.py - fetch the corpus one list at a time, resumably.

The list server is not predictable: the same request takes 2 seconds one minute and
over 100 the next, and a big list can stall past any sensible deadline. So the
fetch is one list per step, each with its own timeout, each saved to its own part
file. Running this again continues where the last run stopped instead of starting
over, and every list that was tried is recorded with what happened, including the
ones that returned nothing, because a corpus that grew only where the server let it
has to say so.

    python3 widen.py             # fetch whatever is missing
    python3 widen.py --status    # what has been tried, and how it went
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PARTS = os.path.join(HERE, "parts")
LOG = os.path.join(PARTS, "attempts.json")
KEEP = (
    "dkim-signature", "from", "return-path", "received", "message-id", "date", "subject",
    "arc-seal", "arc-message-signature", "arc-authentication-results", "authentication-results",
    "list-id", "to", "reply-to", "delivered-to", "mime-version", "content-type",
    "x-originating-ip", "x-mailer", "user-agent", "sender",
)

# The candidate lists. Every one of these is a public Apache list; whether the
# mbox API answers for it is what the attempt log records.
CANDIDATES = [
    ("dev", "kafka.apache.org"),
    ("dev", "spark.apache.org"),
    ("user", "spark.apache.org"),
    ("dev", "hadoop.apache.org"),
    ("user", "hadoop.apache.org"),
    ("dev", "cassandra.apache.org"),
    ("user", "cassandra.apache.org"),
    ("dev", "tomcat.apache.org"),
    ("users", "tomcat.apache.org"),
    ("dev", "httpd.apache.org"),
    ("users", "httpd.apache.org"),
    ("dev", "lucene.apache.org"),
    ("java-user", "lucene.apache.org"),
    ("dev", "poi.apache.org"),
    ("user", "poi.apache.org"),
    ("dev", "commons.apache.org"),
    ("user", "commons.apache.org"),
    ("dev", "shiro.apache.org"),
    ("user", "shiro.apache.org"),
    ("dev", "struts.apache.org"),
    ("user", "struts.apache.org"),
]

URL = "https://lists.apache.org/api/mbox.lua?list=%s&domain=%s"


def headers_of(message):
    head, _, _ = message.partition("\n\n")
    head = re.sub(r"\n[ \t]+", " ", head)
    fields = {}
    for line in head.split("\n"):
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key in KEEP:
            fields.setdefault(key, []).append(value.strip())
    return fields


def load_log():
    if os.path.exists(LOG):
        with open(LOG, encoding="utf-8") as fh:
            return json.load(fh)
    return {"attempts": []}


def save_log(log):
    os.makedirs(PARTS, exist_ok=True)
    with open(LOG, "w", encoding="utf-8") as fh:
        json.dump(log, fh, indent=1, sort_keys=True)
        fh.write("\n")


def fetch_one(name, domain, timeout):
    url = URL % (name, domain)
    tmp = "/tmp/chhanni-%s-%s.mbox" % (name, domain)
    started = time.time()
    try:
        subprocess.run(["curl", "-sS", "-m", str(timeout), "-o", tmp, url], check=True)
    except subprocess.CalledProcessError as exc:
        return {"list": "%s@%s" % (name, domain), "url": url, "status": "failed",
                "note": "curl exit %s" % exc.returncode, "seconds": round(time.time() - started, 1)}
    raw = open(tmp, "rb").read()
    text = raw.decode("utf-8", "replace")
    messages = [headers_of(m) for m in re.split(r"(?m)^From \S+ .*\n", text) if m.strip()]
    messages = [m for m in messages if "from" in m]
    part = {
        "sources": [url],
        "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mbox_sha256": [hashlib.sha256(raw).hexdigest()],
        "mbox_bytes": len(raw),
        "messages": messages,
    }
    slug = "%s-%s" % (name, domain)
    path = os.path.join(PARTS, "part-%s.json" % slug)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(part, fh, indent=1)
        fh.write("\n")
    os.unlink(tmp)
    return {"list": "%s@%s" % (name, domain), "url": url,
            "status": "ok" if messages else "empty",
            "messages": len(messages), "mbox_bytes": len(raw),
            "seconds": round(time.time() - started, 1)}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--status", action="store_true")
    ap.add_argument("--timeout", type=int, default=45)
    ap.add_argument("--max", type=int, default=4, help="stop after this many attempts in one run")
    args = ap.parse_args(argv)

    log = load_log()
    done = {a["list"] for a in log["attempts"] if a["status"] == "ok"}

    if args.status:
        for a in log["attempts"]:
            print("%-34s %-7s %s" % (a["list"], a["status"], a.get("messages", a.get("note", ""))))
        return 0

    tried = 0
    for name, domain in CANDIDATES:
        label = "%s@%s" % (name, domain)
        if label in done or tried >= args.max:
            continue
        result = fetch_one(name, domain, args.timeout)
        log["attempts"] = [a for a in log["attempts"] if a["list"] != label] + [result]
        save_log(log)
        print("%-34s %-7s %s messages %ss" % (label, result["status"], result.get("messages", "-"), result["seconds"]))
        tried += 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
