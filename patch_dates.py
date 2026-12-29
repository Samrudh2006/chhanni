#!/usr/bin/env python3
"""patch_dates.py - make both engines read a Received date the same way.

The first version of the two engines disagreed on two messages out of 2,328, by
three minutes on the slowest hop. The cause was that each engine let its own date
parser guess: Python tried a list of strptime formats, JavaScript called
Date.parse, and the two accept slightly different subsets of the same real-world
header. Guessing in two places is how two implementations drift.

This rewrites both to one explicit rule, from the same regular expression, and
computes the epoch from the components. No format list, no locale, no guessing.
"""

import re

PY_OLD = '''def received_chain(values):
    """Received headers, oldest last in the file, with the delays between hops."""
    hops = []
    for raw in values or []:
        text = unfold(raw)
        stamp = re.search(r";\\s*([^;]+)$", text)
        when = None
        if stamp:
            # a Received date can carry a trailing comment, as in
            # "Tue, 1 Dec 2026 08:12:56 +0000 (UTC)"; strip it before parsing, in
            # both engines, so the two see the same timestamp
            candidate = re.sub(r"\\s*\\([^)]*\\)\\s*$", "", stamp.group(1).strip())
            for fmt in ("%a, %d %b %Y %H:%M:%S %z", "%d %b %Y %H:%M:%S %z",
                        "%a, %d %b %Y %H:%M:%S %Z", "%d %b %Y %H:%M:%S %Z"):
                try:
                    when = dt.datetime.strptime(candidate, fmt)
                    break
                except ValueError:
                    continue
        by = re.search(r"\\bby\\s+([^\\s;]+)", text, re.I)
        hops.append({"raw": text, "at": when, "by": by.group(1) if by else ""})'''

PY_NEW = '''# One rule for a Received date, shared with engine.js. A real header carries a
# weekday or not, a numeric offset or a name, and sometimes a trailing comment;
# rather than let two date parsers disagree about which of those they accept, both
# engines read the same five fields with the same expression and compute the epoch
# from them. The weekday, when present, is ignored: it is redundant with the date.
RECEIVED_DATE = re.compile(
    r"(\\d{1,2})\\s+([A-Za-z]{3})\\s+(\\d{4})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+([+-])(\\d{2})(\\d{2})")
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
        by = re.search(r"\\bby\\s+([^\\s;]+)", text, re.I)
        hops.append({"raw": text, "at": when, "by": by.group(1) if by else ""})'''

JS_OLD = '''function receivedChain(values) {
  var hops = [];
  (values || []).forEach(function (raw) {
    var text = unfold(raw);
    var stamp = text.match(/;\\s*([^;]+)$/);
    var at = null;
    if (stamp) {
      // same normalisation as the Python: drop a trailing "(UTC)" comment
      var candidate = stamp[1].trim().replace(/\\s*\\([^)]*\\)\\s*$/, "");
      var t = Date.parse(candidate);
      if (!isNaN(t)) at = t;
    }
    var by = text.match(/\\bby\\s+([^\\s;]+)/i);
    hops.push({ raw: text, at: at, by: by ? by[1] : "" });
  });'''

JS_NEW = '''/* One rule for a Received date, the same expression as chhanni.RECEIVED_DATE:
 * weekday ignored, numeric offset required, epoch computed from the components so
 * neither engine is guessing at a format the other might not accept. */
var RECEIVED_DATE = /(\\d{1,2})\\s+([A-Za-z]{3})\\s+(\\d{4})\\s+(\\d{2}):(\\d{2}):(\\d{2})\\s+([+-])(\\d{2})(\\d{2})/;
var MONTHS = { jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6, jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12 };

function parseReceivedDate(text) {
  var m = RECEIVED_DATE.exec(unfold(text));
  if (!m) return null;
  var month = MONTHS[m[2].toLowerCase()];
  if (!month) return null;
  var offset = (Number(m[8]) * 60 + Number(m[9])) * (m[7] === "+" ? 1 : -1);
  var at = Date.UTC(Number(m[3]), month - 1, Number(m[1]), Number(m[4]), Number(m[5]), Number(m[6]));
  return at - offset * 60000;
}

function receivedChain(values) {
  var hops = [];
  (values || []).forEach(function (raw) {
    var text = unfold(raw);
    var at = parseReceivedDate(text);
    var by = text.match(/\\bby\\s+([^\\s;]+)/i);
    hops.push({ raw: text, at: at, by: by ? by[1] : "" });
  });'''


def main():
    with open("chhanni.py", encoding="utf-8") as fh:
        source = fh.read()
    assert PY_OLD in source, "python received_chain did not match"
    with open("chhanni.py", "w", encoding="utf-8") as fh:
        fh.write(source.replace(PY_OLD, PY_NEW))

    with open("engine.js", encoding="utf-8") as fh:
        js = fh.read()
    assert JS_OLD in js, "javascript receivedChain did not match"
    with open("engine.js", "w", encoding="utf-8") as fh:
        fh.write(js.replace(JS_OLD, JS_NEW))
    print("both engines now read a Received date with one rule")


if __name__ == "__main__":
    main()
