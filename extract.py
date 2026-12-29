#!/usr/bin/env python3
"""extract.py - pin a real corpus of message headers.

chhanni's claims are about real mail, so the data is real mail: one public
mailing list's mbox, downloaded by one command, with the headers of every message
kept and the bodies dropped. The manifest records the mbox's sha256 and size, so
the extract names the bytes it came from and can be rebuilt.

    python3 extract.py --url URL --out data/kafka-dev-headers.json
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys
import time

# The headers chhanni reads. Anything else is dropped, which is why the file is
# small enough to commit while the mbox it came from is 6 MB.
DEFAULT_URL = "https://lists.apache.org/api/mbox.lua?list=%s&domain=%s"
DEFAULT_LISTS = [
    ("dev", "kafka.apache.org"),
    ("users", "kafka.apache.org"),
    ("dev", "spark.apache.org"),
    ("users", "spark.apache.org"),
    ("dev", "hadoop.apache.org"),
    ("user", "hadoop.apache.org"),
    ("dev", "cassandra.apache.org"),
    ("user", "cassandra.apache.org"),
    ("dev", "tomcat.apache.org"),
    ("users", "tomcat.apache.org"),
]

KEEP = (
    "dkim-signature", "from", "return-path", "received", "message-id", "date", "subject",
    "arc-seal", "arc-message-signature", "arc-authentication-results", "authentication-results",
    "list-id", "to", "reply-to", "delivered-to", "mime-version", "content-type",
    "x-originating-ip", "x-mailer", "user-agent", "sender",
)


def fetch(url, path):
    subprocess.run(["curl", "-sS", "-m", "120", "-o", path, url], check=True)
    return open(path, "rb").read()


def split_messages(raw):
    text = raw.decode("utf-8", "replace")
    parts = re.split(r"(?m)^From \S+ .*\n", text)
    return [p for p in parts if p.strip()]


def headers_of(message):
    head, _, _ = message.partition("\n\n")
    head = re.sub(r"\n[ \t]+", " ", head)  # unfold
    fields = {}
    for line in head.split("\n"):
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()
        if key not in KEEP:
            continue
        fields.setdefault(key, []).append(value.strip())
    return fields


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="append", default=None,
                    help="list=domain, repeatable; defaults to the set below")
    ap.add_argument("--url", default=None, help="a single mbox URL instead of --list")
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                  "data", "kafka-dev-headers.json"))
    ap.add_argument("--mbox", default="/tmp/chhanni.mbox")
    args = ap.parse_args(argv)

    if args.url:
        urls = [args.url]
    elif args.list:
        urls = ["https://lists.apache.org/api/mbox.lua?list=%s&domain=%s" % tuple(item.split("=", 1))
                for item in args.list]
    else:
        urls = [DEFAULT_URL % (name, domain) for name, domain in DEFAULT_LISTS]

    messages, parts, total_bytes, digests = [], [], 0, []
    # ten mboxes take four minutes one at a time and about thirty seconds in
    # parallel, and the list server is happy to serve them in parallel
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        fetched = list(pool.map(lambda pair: (pair[1], fetch(pair[1], args.mbox + ".%d" % pair[0])),
                                 enumerate(urls)))
    for url, raw in fetched:
        total_bytes += len(raw)
        digests.append(hashlib.sha256(raw).hexdigest())
        got = [headers_of(m) for m in split_messages(raw)]
        got = [m for m in got if "from" in m]
        print("  %-40s %5d messages" % (url.split("list=")[-1], len(got)))
        messages.extend(got)
        parts.append(url)

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    doc = {
        "sources": parts,
        "fetched": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mbox_sha256": digests,
        "mbox_bytes": total_bytes,
        "messages": messages,
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
        fh.write("\n")

    dkim = sum(1 for m in messages if "dkim-signature" in m)
    print(f"{len(messages)} messages from {len(parts)} lists, {dkim} with a DKIM-Signature, "
          f"{doc['mbox_bytes']:,} bytes of mbox")
    print(f"wrote {args.out} ({os.path.getsize(args.out):,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
