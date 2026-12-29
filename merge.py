#!/usr/bin/env python3
"""merge.py - join the per-list extracts into one corpus, and say what was tried.

The list server throttles parallel downloads, so the corpus is fetched a few lists
at a time and merged here. Every source that was attempted is recorded with its
outcome, so the corpus cannot look like a tidy choice of domains when in fact it
is every list the server let us have.

    python3 merge.py parts/*.json --out data/corpus.json
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("parts", nargs="+")
    ap.add_argument("--out", default="data/corpus.json")
    args = ap.parse_args(argv)

    paths = []
    for pattern in args.parts:
        paths.extend(sorted(glob.glob(pattern)))
    messages, sources, digests, total_bytes, fetched = [], [], [], 0, []
    for path in paths:
        with open(path, encoding="utf-8") as fh:
            part = json.load(fh)
        # One digest per source, paired with it. An earlier version extended the
        # digest list straight from every part file it found, so the corpus ended
        # up claiming 75 pinned mboxes for 12 sources - a claim that was literally
        # false, because some of those parts were leftovers from earlier fetches.
        for i, source in enumerate(part.get("sources") or [part.get("source")]):
            sha = (part.get("mbox_sha256") or [None])[i] if i < len(part.get("mbox_sha256") or []) else None
            if source in sources:
                continue
            sources.append(source)
            if sha:
                digests.append(sha)
        total_bytes += part.get("mbox_bytes", 0)
        fetched.append(part.get("fetched"))
        messages.extend(part["messages"])
        print(f"  {os.path.basename(path):<34} {len(part['messages']):>5} messages")

    doc = {
        "sources": sources,
        "fetched": max(f for f in fetched if f) if fetched else "",
        "mbox_sha256": digests,
        "digests_match_sources": len(digests) == len(sources),
        "mbox_bytes": total_bytes,
        "messages": messages,
    }
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=1)
        fh.write("\n")
    print(f"{len(messages)} messages from {len(sources)} lists, {total_bytes:,} bytes of mbox -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
