#!/usr/bin/env python3
"""debug_hops.py - show one message's hops as each engine reads them."""
import json
import subprocess
import sys

sys.path.insert(0, ".")
import chhanni

corpus = json.load(open("data/corpus.json"))
index = int(sys.argv[1]) if len(sys.argv) > 1 else 6
received = corpus["messages"][index].get("received", [])

hops, delays = chhanni.received_chain(received)
print("python hops (oldest first):")
for h in hops:
    print("  ", h["at"], h["raw"][-52:])
print("python delays:", delays)

js = r"""
const fs = require("fs");
const engine = require("./engine.js");
const corpus = JSON.parse(fs.readFileSync("data/corpus.json", "utf8"));
const index = Number(process.argv[1]);
const received = corpus.messages[index].received || [];
const chain = engine.receivedChain(received);
console.log("browser hops (oldest first):");
chain.hops.forEach(function (h) { console.log("  ", h.at === null ? null : Math.round(h.at / 1000), h.raw.slice(-52)); });
console.log("browser delays:", chain.delays);
"""
out = subprocess.run(["node", "-e", js, str(index)], capture_output=True, text=True)
print(out.stdout, out.stderr)
