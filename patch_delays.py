#!/usr/bin/env python3
"""patch_delays.py - hop delays in whole seconds, in both engines.

The two engines agreed on every message except the delay figure: Python rounded
the delay to a tenth of a minute and JavaScript to a hundredth, so 27 seconds read
as 0.5 in one and 0.45 in the other. Rounding a duration twice, in two languages,
is the same defect the avadhi lane hit with shares: the canonical form should
carry the exact integer and only the display should round.
"""

PY_EDITS = [
    ("            delays.append(round((b - a) / 60.0, 1))",
     "            # whole seconds: the canonical form carries the exact integer and only\n"
     "            # the display rounds, so two implementations cannot disagree about a\n"
     "            # duration neither of them measured to more precision than this\n"
     "            delays.append(b - a)"),
    ("    worst = max(delays) if delays else None",
     "    worst = max(delays) if delays else None\n"
     "    worst_seconds = worst"),
    ('        "worst_hop_minutes": worst,',
     '        "worst_hop_minutes": None if worst is None else round(worst / 60.0, 1),\n'
     '        "worst_hop_seconds": worst_seconds,'),
    ('        "worst_hop_x100": None if result["worst_hop_minutes"] is None else int(round(result["worst_hop_minutes"] * 100)),',
     '        "worst_hop_seconds": result.get("worst_hop_seconds"),'),
]

JS_EDITS = [
    ("    if (a !== null && b !== null) delays.push(Math.round((b - a) / 600) / 100); // minutes, 2dp",
     "    // whole seconds, as the Python does: the canonical form carries the integer\n"
     "    if (a !== null && b !== null) delays.push(Math.round((b - a) / 1000));"),
    ("  var worst = chain.delays.length ? Math.max.apply(null, chain.delays) : null;",
     "  var worst = chain.delays.length ? Math.max.apply(null, chain.delays) : null;\n"
     "  var worstSeconds = worst;"),
    ("    worst_hop_minutes: worst,",
     "    worst_hop_minutes: worst === null ? null : Math.round(worst / 6) / 10,\n"
     "    worst_hop_seconds: worstSeconds,"),
    ("    worst_hop_x100: result.worst_hop_minutes == null ? null : Math.round(result.worst_hop_minutes * 100),",
     "    worst_hop_seconds: result.worst_hop_seconds == null ? null : result.worst_hop_seconds,"),
]


def apply(path, edits):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    for old, new in edits:
        assert old in text, "%s: %r not found" % (path, old[:60])
        text = text.replace(old, new)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("patched", path)


if __name__ == "__main__":
    apply("chhanni.py", PY_EDITS)
    apply("engine.js", JS_EDITS)
