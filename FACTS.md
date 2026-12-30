# chhanni - the facts

What this tool measured, on what data, with the command that reproduces each number.
Everything on the page is rendered from `results/measurement.json` and
`results/comparison.json`; if a number here and a number on the page ever disagree, that is
the defect.

## The corpus

Apache's public list archive serves any list's mbox at `lists.apache.org/api/mbox.lua` with no
key and no account. `widen.py` fetches one list per attempt, each with its own timeout, and
records what every attempt did. Eleven lists carry mail in the corpus; the attempt log records twelve attempts, one of which returned nothing and one of which timed out.

| | |
| --- | --- |
| messages | 2,328 |
| lists | 11 |
| mbox bytes | 24,268,412 |
| headers kept | DKIM-Signature, From, Return-Path, Received, Message-ID, Date, Subject, ARC-*, Authentication-Results, List-Id, To, Reply-To, Delivered-To, MIME headers |
| bodies | dropped, not stored |

```
python3 widen.py            # fetch whatever is missing, one list per attempt
python3 widen.py --status   # what every attempt did
python3 merge.py "parts/part-*.json" --out data/corpus.json
jq '.messages | length' data/corpus.json
jq -r '.sources[]' data/corpus.json
```

Every attempt is recorded, including the ones that produced nothing, because a corpus that
grew only where the server let it has to say so:

| list | outcome | messages | seconds |
| --- | --- | --- | --- |
| dev@kafka.apache.org | ok | 846 | 26.2 |
| dev@spark.apache.org | ok | 234 | 14.9 |
| user@spark.apache.org | ok | 4 | 0.9 |
| dev@hadoop.apache.org | empty | 0 | 0.6 |
| user@hadoop.apache.org | ok | 9 | 1.1 |
| dev@cassandra.apache.org | ok | 142 | 12.8 |
| user@cassandra.apache.org | ok | 1 | 0.7 |
| dev@tomcat.apache.org | failed | - | 45.0 |
| users@tomcat.apache.org | ok | 101 | 4.0 |
| dev@httpd.apache.org | ok | 84 | 3.2 |
| users@httpd.apache.org | ok | 3 | 0.8 |
| dev@lucene.apache.org | ok | 58 | 9.7 |

`dev@tomcat.apache.org` failed with curl exit 28: the download stopped at 11,386,454 bytes when
the 45-second deadline hit. That list is not in the corpus, and the page says so.

## The policies

`policies.py` asks Cloudflare's public DNS-over-HTTPS resolver for `_dmarc.<domain>` and the SPF
record of every sender domain in the corpus, and walks every `include:` and `redirect=` to count
what the record costs a receiver under RFC 7208 4.6.4. The answers are cached in
`data/dmarc-policies.json` with the time of the read, so the page does not query DNS and the
numbers do not move under a reader.

```
python3 policies.py
jq '.checked, (.domains | length)' data/dmarc-policies.json
```

34 sender domains, by the policy they publish: 16 `p=none`, 10 with no DMARC record at all,
8 `quarantine`. No sender domain in this corpus exceeds ten SPF lookups, so that check is in the
tool and has not fired on this data. That is written down rather than left to look like a pass.

## What the corpus shows

| number | value | method |
| --- | --- | --- |
| messages | 2,328 | every message in the pinned corpus |
| with a DKIM-Signature | 2,299 | one or more `DKIM-Signature` headers present |
| record `dkim=pass` | 907 | `Authentication-Results` says pass for DKIM |
| signature covers From | 2,299 of 2,299 | the `h=` tag includes `from` |
| aligned with the sender | 2,277 | `d=` shares the last two labels with the From domain |
| misaligned | 22 | a pass whose `d=` is not the sender's domain |
| from a `p=none` domain | 658 | the From domain's DMARC record says `p=none` |
| slowest hop at least an hour | 592 | the largest gap between consecutive Received timestamps |

```
python3 measure.py
jq '.headline, .findings_by_id, .senders.domains_by_policy' results/measurement.json
```

The 592 slow hops are mailing-list queues, not mail security. The tool flags them at low
severity and the page says what they are; the number is large because public lists are slow, and
it is not evidence of anything else.

## The counter-example hunt

The mechanism that matters most on paper is a signature that passes while its `h=` tag omits
`From`: a forwarder can then rewrite the sender and the signature still verifies. `hunt.py`
searches the corpus for it.

```
python3 hunt.py
jq '.counts' <(python3 hunt.py --json)
```

It occurs **zero times in 2,299 signatures**. That is not evidence the check is useless; it is
evidence that a mailing-list archive cannot answer the question, because a list signs its own
mail with its own `d=` and nobody rewrites the sender in transit. The page says exactly that.

What the corpus does contain is the other shape, 22 times: a message whose visible sender is
`contacto@bernardobotella.com` or `nikita@shupletsov.ca`, signed `d=…gappssmtp.com`, on domains
that publish no DMARC record at all. The signature authenticates Google's sending platform, the
reader sees the person's domain, and nothing anywhere enforces a rule about the mismatch. That
message is the page's opening example and the workspace's first preset.

## What the free checkers print

`results/comparison.json` records the same message given to three free header analyzers that
accept a pasted header, and what each printed. Read the file for the verbatim output; the
finding is:

- **MXToolbox** prints the DMARC record for the sender's domain, marks it "Policy Not Enabled",
  and shows alignment as icons. It does show the policy.
- **Google Admin Toolbox** prints `DKIM: pass with domain Unknown!` on a message whose `d=` is in
  plain text, and no SPF, DMARC or policy at all.
- **Microsoft Message Header Analyzer** prints every field in order plus the hop delays, and
  says nothing about alignment or policy.
- **EasyDMARC** does not accept a pasted header (mailbox or `.eml` upload only), so it was
  attempted and excluded rather than compared.

MXToolbox's DKIM verdict is marked **not comparable**: a pasted header carries no body, so the
signature cannot be verified, and the page itself warns about it. Counting that as a tool
missing something would be a rigged test.

## Two engines, one answer

`engine.js` is the same analysis as `chhanni.py`, written a second time for the browser. Both
hash the canonical analysis of every message in the corpus; the page prints both fingerprints
for the opening example.

```
python3 engine_check.py
jq -r '.engine.sha256' results/measurement.json
```

Getting them to agree found three defects, all in my own code:

1. **Two date parsers, two answers.** Python tried a list of `strptime` formats and JavaScript
   called `Date.parse`; they accept different subsets of the same real Received header and
   disagreed on the slowest hop of two messages out of 2,328. Both now read the same five fields
   with the same regular expression and compute the epoch from the components.
2. **The same duration rounded twice.** Python rounded a hop delay to a tenth of a minute,
   JavaScript to a hundredth, so 27 seconds read 0.5 in one and 0.45 in the other. The canonical
   form carries whole seconds; only the display rounds.
3. **A falsy zero in a JavaScript sort.** Findings sort by severity with high first, and
   `rank.high` is 0, so `rank[severity] || 3` sorted every high finding to the end. One message
   in 2,328 came out with the same findings in a different order - which a check that only
   compared the set of findings would have passed.

`engine_check.py` now diffs message by message and prints the first five that differ, with both
values, instead of only reporting that the hashes disagree.

## The report is reproducible, and the build does not write it

`results/measurement.json` is tracked, because the page fetches it at runtime - there is no build
step between the repository and the page - and its `report_sha256`, engine hash and file pins are
the provenance a reader checks a number against. What it must not be is a file the build rewrites.
It used to be: a CI step ran `python3 measure.py` inside the checkout, so every run restamped the
file, left the worktree dirty, and a comparison that popped the stamp out of both sides still
passed. The rewrite was invisible to the check that existed to catch exactly that.

Two things fixed it. The report now carries no wall clock, so a run reproduces it byte for byte; a
run's own time and duration are written beside it, as `<report>-run.json`, which is not tracked.
And the check generates the report outside the checkout and compares it whole, with nothing
stripped:

```
python3 measure.py --out /tmp/measurement.json    # writes /tmp/measurement.json and /tmp/measurement-run.json
cmp results/measurement.json /tmp/measurement.json
python3 scripts/check_tracked_build_outputs.py    # no workflow step writes a path in the index
```

`scripts/check_tracked_build_outputs.py` is the rule behind that fix rather than the fix's
description: it reads the index and every step in `.github/workflows`, works out which paths each
step writes - an explicit `--out`, a shell redirection, the destination of `cp`, or the default
output of a known build or install command - and fails when one of them is tracked, naming the
workflow, job, step and command. It prints how many tracked files it examined, and it fails rather
than passes when that number is zero. Proved in the failing direction on the workflow as it was:
reverting the measure step to `python3 measure.py` makes it name that step and
`results/measurement.json`.

## What chhanni does not claim

- It does not verify a signature's cryptography. A pasted header has no body to hash, so what is
  checked is what the signature claims to cover, not whether the maths holds.
- It does not do alignment the way DMARC does. The comparison is the last two labels, not a
  public-suffix lookup, and the page says so wherever alignment appears.
- It does not describe the internet. It describes 2,328 messages from eleven Apache lists, and
  every number on the page carries that scope.
