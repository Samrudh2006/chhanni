# chhanni

**A pass is not a verdict. chhanni reads what an email's authentication result actually covers.**

2,328 messages · 11 public lists · 2,299 signatures · 22 misaligned passes · 3 free checkers compared · 2 engines that agree

[Use it now](https://samrudh2006.github.io/chhanni/workspace.html) · [The page](https://samrudh2006.github.io/chhanni/) · [FACTS](FACTS.md)

---

## About

A mail gateway writes `dkim=pass` and everyone downstream reads it as "this message is from who it
says". Often it is not what the pass says. The signature can belong to the platform that sent the
mail rather than the person in the From line, and the sender's domain can publish a policy that
asks receivers to deliver a forgery anyway.

chhanni reads the headers of a message and answers five questions a pass does not: which headers
the signature signs, whether the signing domain is the sender's domain, what policy is in force
for the sender's domain, what the SPF record costs a receiver to evaluate, and where the message
actually travelled. It answers them from the headers you paste, in your browser, with nothing
uploaded.

The opening example is a real message from the pinned corpus: `contacto@bernardobotella.com`,
signed `d=bernardobotella-com.20260707.gappssmtp.com`, on a domain publishing no DMARC record at
all. The signature authenticates Google's sending platform; the reader sees the person's domain;
nothing anywhere enforces a rule about the mismatch.

## Use it now

Open the workspace, paste the headers of any email (Gmail: *Show original*; Outlook: *View > View
message source*), and press **read it**. Or load one of the three real messages from the corpus
with one click.

The reading gives you: a one-line verdict, the signing domain against the visible sender, the
policy in force, every finding with the reason it matters, every signature in the message with the
headers it covers, what the receiver recorded, and the hop delays. Runs stay in a strip at the
bottom so you can put one back after reading another.

Nothing is uploaded. The analysis is `engine.js`, in the tab.

## How it is built

```
        data/corpus.json  (2,328 messages, headers only, 24,268,412 bytes of mbox pinned)
                |
    +-----------+------------+
    |                        |
chhanni.py                 engine.js
the analysis, the           the same analysis for
measurement, the            the browser, compared
counter-example hunt        message by message
    |                        |
results/measurement.json ---+--- both fingerprints printed on the page
    |
index.html + app.js          workspace.html + workspace.js
```

- **`chhanni.py`** is the analysis: DKIM tags, alignment, the recorded verdicts, the Received
  chain, and the findings with their reasons. `measure()` runs it over the corpus.
- **`engine.js`** is the same analysis written a second time for the browser. `engine_check.py`
  compares the canonical analysis of all 2,328 messages and prints the first five that differ
  when they do.
- **`widen.py`** fetches the corpus one list per attempt, resumably, recording what every attempt
  did - including the list that returned nothing and the one that timed out mid-download.
- **`policies.py`** reads each sender domain's DMARC and SPF records over DNS-over-HTTPS and
  walks every `include:` and `redirect=` to count what the record costs a receiver.
- **`measure.py`** writes `results/measurement.json`, which is the only source the page renders
  its numbers from.
- **`hunt.py`** is the counter-example hunt: it looks for the cases the tool claims to catch and
  reports honestly when a case does not occur.

## Commands

```bash
git clone https://github.com/Samrudh2006/chhanni && cd chhanni

python3 chhanni.py read FILE     # one message's headers, from the command line
python3 measure.py               # the numbers on the page -> results/measurement.json
python3 engine_check.py          # Python engine vs browser engine, message by message
python3 chhanni.py selftest      # the parser cases
python3 hunt.py                  # the counter-example hunt

python3 widen.py                 # fetch the corpus, one list per attempt, resumably
python3 widen.py --status        # what every attempt did
python3 merge.py "parts/part-*.json" --out data/corpus.json
python3 policies.py              # DMARC and SPF for every sender domain, over DoH
python3 gen_presets.py           # rebuild the three example messages
```

Python 3.9+ and the standard library only. Every source is free: Apache's public list archive and
Cloudflare's public DNS-over-HTTPS resolver. No key, no account, no paid plan.

The first five commands run against the corpus committed in `data/corpus.json`, so they work in a
fresh clone with no network at all; `measure.py` reproduces the committed `results/measurement.json`
byte for byte. The last five are the ones that go out to the network: `widen.py` fetches the lists,
`policies.py` asks Cloudflare's resolver, `merge.py` and `gen_presets.py` rebuild files from what
those fetched. Nothing here needs a key, an account or a paid plan, and the two failures in the
attempt log (one list empty, one timed out) are recorded rather than retried into silence.

## Measured

Every figure below comes from `results/measurement.json`, produced by `measure.py` against the
pinned corpus (24,268,412 bytes of mbox, sha256 recorded per list).

| number | value | method |
| --- | --- | --- |
| messages | 2,328 | every message in the corpus, headers only |
| lists | 11 | lists with mail in the corpus; the attempt log records 12 attempts, one empty and one timed out |
| record `dkim=pass` | 907 | `Authentication-Results` says pass for DKIM |
| signature covers From | 2,299 of 2,299 | the `h=` tag includes `from` |
| aligned with the sender | 2,277 | `d=` shares the last two labels with the From domain |
| misaligned | 22 | a pass whose `d=` is not the sender's domain |
| from a `p=none` domain | 658 | the From domain's DMARC record says `p=none` |
| sender domains | 34 | 16 `p=none`, 10 no record, 8 `quarantine` |

## Tests

| check | what it proves | count |
| --- | --- | --- |
| `engine_check.py` | the two engines read the corpus identically | 2,328 messages |
| `measure.py` determinism | the report builds twice to the same numbers | 2 runs |
| `hunt.py` | the cases the tool claims to catch, counted | 6 case types |
| `chhanni.py selftest` | tag parsing, alignment, A-R parsing, dates | see the file |
| `scripts/check_tracked_build_outputs.py` | no workflow step writes a path that is in the index | every tracked file, every step |

## What chhanni does not claim

- It does not verify a signature's cryptography. A pasted header has no body to hash, so what is
  checked is what the signature claims to cover, not whether the maths holds.
- It does not do alignment the way DMARC does: the comparison is the last two labels, not a
  public-suffix lookup.
- It does not describe the internet. It describes 2,328 messages from eleven Apache lists, and
  every number on the page carries that scope.
- The `h=`-omits-From case occurs zero times in this corpus. A mailing-list archive cannot contain
  it, and the page says so rather than implying the check found nothing to find.

## What next

- A corpus that can answer the `h=` question: forwarded mail, or messages with a recorded rewrite.
- SPF evaluation against a real sending IP, not only the record's cost.
- The comparison file grown to tools that accept an `.eml`, so DKIM authentication can be compared
  on the same input.
