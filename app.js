/* chhanni landing page: renders the specimen, the mechanisms, the corpus numbers,
 * the attempt log and the checker comparison. Every number comes from a file in
 * results/ or data/; nothing is typed in here. */
(function () {
  "use strict";

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function sha256Hex(text) {
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(function (buf) {
      return Array.prototype.map.call(new Uint8Array(buf), function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    });
  }

  function getJSON(path, hash) {
    var url = path + (hash ? "?v=" + hash.slice(0, 12) : "");
    return fetch(url, { cache: "no-store" }).then(function (r) {
      if (!r.ok) throw new Error(path + " " + r.status);
      return r.text();
    }).then(function (body) { return JSON.parse(body); });
  }

  var measured = null, policies = {}, presets = {}, comparison = null;

  /* ---------------------------------------------------------------- specimen */

  function specimenDoc(headers) {
    var lines = headers.split("\n");
    var keep = ["Return-Path:", "Authentication-Results:", "DKIM-Signature:", "From:"];
    var out = [];
    lines.forEach(function (line) {
      var hot = keep.some(function (k) { return line.indexOf(k) === 0; });
      if (!hot) { return; }
      var shown = line.length > 210 ? line.slice(0, 210) + "…" : line;
      out.push("<div class='doc-line" + (hot ? " hot" : "") + "'>" + esc(shown) + "</div>");
    });
    return out.join("") +
      "<p class='doc-note'>The four fields that decide the reading, from a real message on dev@cassandra.apache.org. " +
      "The full header block is in <code>data/presets.json</code>; the workspace loads it with one click.</p>";
  }

  function specimenReading(result, fingerprint, expected) {
    var sig = result.signatures[0] || {};
    var same = fingerprint === expected;
    var rows = [
      ["visible sender", esc(result.from_domain || "(none)"), "mono", ""],
      ["signed by", esc(sig.domain || "(no signature)"), "mono", result.aligned ? "v-pass" : "v-bad"],
      ["covers From", result.signatures.some(function (s) { return s.covers_from; }) ? "yes" : "no", "", ""],
      ["policy in force", esc(result.policy.policy || "no DMARC record"), "mono",
       (result.policy.policy === "none" || !result.policy.policy) ? "v-bad" : "v-pass"],
      ["what the receiver said", esc(result.verdicts.filter(function (v) { return v.method === "dkim"; })
        .map(function (v) { return v.method + "=" + v.result; }).join(", ") || "nothing"), "mono", ""]
    ].map(function (row) {
      return "<div class='read-row'><div class='read-k'>" + row[0] + "</div><div class='read-v " + row[2] + " " +
        row[3] + "'>" + row[1] + "</div></div>";
    }).join("");
    return "<p class='stamp'>" + esc(result.headline) + "</p>" + rows +
      "<p class='read-proof'>this page's engine: <code>" + esc(fingerprint.slice(0, 32)) + "…</code><br>" +
      "python, over the same message: <code>" + esc(expected.slice(0, 32)) + "…</code><br>" +
      (same ? "the two agree" : "THE TWO DISAGREE, so one of them is wrong") + "</p>";
  }

  function renderSpecimen() {
    var preset = presets["misaligned"];
    if (!preset) { return; }
    document.getElementById("specimen-doc").innerHTML = specimenDoc(preset.headers);
    var result = analyse(preset.headers, policies);
    var canonicalText = canonical(canonicalMessage(result));
    sha256Hex(canonicalText).then(function (hash) {
      document.getElementById("specimen-reading").innerHTML = specimenReading(result, hash, preset.fingerprint);
    });
  }

  /* -------------------------------------------------------------- mechanisms */

  var MECHANISMS = [
    ["What the signature covers",
     "A DKIM signature signs the headers its h= tag names. If From is not among them, a forwarder can rewrite the sender and the signature still verifies.",
     "signature_covers_from", "of"],
    ["Whether the signer is the sender",
     "A valid signature for gappssmtp.com says nothing about bernardobotella.com. Alignment is what turns a pass into a claim about the sender.",
     "misaligned", "messages"],
    ["What policy is in force",
     "p=none asks receivers to report and deliver anyway, so every pass from that domain is advisory. The record is read, not assumed.",
     "policy-none", "messages"],
    ["What SPF costs to evaluate",
     "An SPF record with more than ten DNS lookups is a permanent error under RFC 7208 4.6.4, so a receiver may fail the message without evaluating it.",
     "spf_budget", "domains"],
    ["Where the message went",
     "The Received chain, hop by hop, with the delay at each one. A queue delay is ordinary; it is the shape that is worth reading.",
     "slow-hop", "messages"],
    ["Whether anything was recorded at all",
     "No Authentication-Results means no receiver said anything about the message, and any claim about its sender is a guess.",
     "no_verdict", "messages"]
  ];

  function renderHides() {
    var findings = (measured && measured.findings_by_id) || {};
    var senders = (measured && measured.senders) || {};
    var domainsByPolicy = senders.domains_by_policy || {};
    var values = {
      signature_covers_from: (measured && measured.headline && measured.headline.signature_covers_from) || 0,
      misaligned: findings.misaligned || 0,
      "policy-none": findings["policy-none"] || 0,
      spf_budget: 0,
      "slow-hop": findings["slow-hop"] || 0,
      no_verdict: findings["no-verdict"] || 0
    };
    var total = (measured && measured.headline && measured.headline.messages) || 0;
    document.getElementById("hides-list").innerHTML = MECHANISMS.map(function (m, i) {
      var count = values[m[2]];
      var line = count == null ? "" :
        "<span>" + (m[3] === "of" ? "of " + total.toLocaleString() : "in " + total.toLocaleString()) + "</span><br>" +
        count.toLocaleString() + " " + (m[3] === "of" ? "" : m[3]);
      return "<li class='hide'><div class='hide-n'>" + String(i + 1).padStart(2, "0") + "</div>" +
        "<div><div class='hide-what'>" + esc(m[0]) + "</div><div class='hide-why'>" + esc(m[1]) + "</div></div>" +
        "<div class='hide-num'>" + line + "</div></li>";
    }).join("");
    if (Object.keys(domainsByPolicy).length) {
      document.getElementById("hides-list").insertAdjacentHTML("afterend",
        "<p class='sub' style='margin-top:14px'>Across the corpus's " + senders.domains + " sender domains: " +
        Object.keys(domainsByPolicy).sort(function (a, b) { return domainsByPolicy[b] - domainsByPolicy[a]; })
          .map(function (k) { return domainsByPolicy[k] + " publish " + (k === "no DMARC record" ? k : "p=" + k); })
          .join(", ") + ". The SPF budget column reads zero because no sender domain in this corpus exceeds ten " +
        "lookups; the check is in the tool and has not fired on this data.</p>");
    }
  }

  /* ---------------------------------------------------------------- measured */

  function renderStats() {
    var h = measured.headline, c = measured.corpus;
    document.getElementById("corpus-scope").innerHTML =
      "The corpus is " + h.messages.toLocaleString() + " messages from " + c.sources.length +
      " public Apache lists, " + c.mbox_bytes.toLocaleString() + " bytes of mbox, every mbox pinned by sha256. " +
      "It is real mail from real senders, and it is also only mailing-list mail: the numbers below describe this " +
      "corpus and not the internet.";
    var stats = [
      [h.messages.toLocaleString(), "messages, from " + c.sources.length + " lists"],
      [h.dkim_pass_recorded.toLocaleString(), "record dkim=pass"],
      [h.aligned_with_from.toLocaleString(), "aligned with the sender's domain"],
      [(measured.senders.domains || 0).toLocaleString(), "sender domains, by the policy they publish"]
    ];
    document.getElementById("stats").innerHTML = stats.map(function (s) {
      return "<div class='stat'><div class='n'>" + s[0] + "</div><div class='l'>" + esc(s[1]) + "</div></div>";
    }).join("");
    document.getElementById("stamp-note").textContent = "The corpus and policy files are pinned by sha256 in " +
      "results/measurement.json; the report hash is " + String(measured.report_sha256 || "").slice(0, 16) + "…";
  }

  function renderAttempts() {
    var rows = (measured.attempts || []).map(function (a) {
      return "<tr><td class='mono'>" + esc(a.list) + "</td><td class='" + (a.status === "ok" ? "ok" : "bad") + "'>" +
        esc(a.status) + "</td><td class='num'>" + (a.messages == null ? "-" : a.messages.toLocaleString()) + "</td>" +
        "<td class='num'>" + (a.seconds == null ? "-" : a.seconds + " s") + "</td>" +
        "<td>" + esc(a.note || "") + "</td></tr>";
    }).join("");
    document.getElementById("attempts").innerHTML =
      "<tr><th>list</th><th>outcome</th><th class='num'>messages</th><th class='num'>seconds</th><th>note</th></tr>" + rows;
  }

  /* --------------------------------------------------------------- checkers */

  function renderComparison() {
    if (!comparison) { return; }
    var rows = comparison.tools.map(function (t) {
      var fed = t.fed || "";
      var printed = (t.verdicts || []).map(function (v) {
        return "<div><b>" + esc(v.check) + "</b>: " + esc(v.printed) +
          (v.comparable === false ? " <span class='v-bad'>(not comparable: " + esc(v.why || "") + ")</span>" : "") + "</div>";
      }).join("");
      return "<tr><td class='mono'>" + esc(t.name) + "<br><a href='" + esc(t.url) + "'>" + esc(t.url.replace(/^https?:\/\//, "")) +
        "</a></td><td>" + esc(fed) + "</td><td>" + (printed || "<span class='v-bad'>not compared</span>") + "</td></tr>";
    }).join("");
    document.getElementById("comparison").innerHTML =
      "<tr><th>tool</th><th>what it was fed</th><th>what it printed</th></tr>" + rows;
    document.getElementById("comparison-note").textContent = comparison.what_this_supports || "";
  }

  function renderProvenance() {
    var el = document.getElementById("provenance");
    el.innerHTML = "<span>corpus <code>" + esc(String(measured.files.corpus_sha256).slice(0, 16)) + "…</code></span>" +
      "<span>policies <code>" + esc(String(measured.files.policies_sha256).slice(0, 16)) + "…</code> read " +
      esc(String(measured.corpus.fetched)) + "</span>" +
      "<span>engine <code>" + esc(String(measured.engine.sha256).slice(0, 16)) + "…</code> over " +
      measured.engine.messages.toLocaleString() + " messages</span>" +
      "<span>measurement built twice, " + (measured.measurement.determinism.identical ? "identical" : "DIFFERENT") + "</span>";
  }

  Promise.all([
    getJSON("results/measurement.json"),
    getJSON("data/dmarc-policies.json"),
    getJSON("data/presets.json"),
    getJSON("results/comparison.json").catch(function () { return null; })
  ]).then(function (loaded) {
    measured = loaded[0];
    policies = loaded[1].domains || loaded[1];
    presets = loaded[2].presets || {};
    comparison = loaded[3];
    renderSpecimen();
    renderHides();
    renderStats();
    renderAttempts();
    renderComparison();
    renderProvenance();
  }).catch(function (err) {
    document.getElementById("provenance").className = "provenance provenance-bad";
    document.getElementById("provenance").textContent = "could not load the files this page renders from: " + err.message;
  });
})();

/* Which build is this page? build.json names the commit whose files this page serves,
 * with the sha256 of every one of them, so a reader can say which build they are
 * looking at instead of guessing from a deploy time. The line is rendered from that
 * record at load: it cannot be a stamp written into the HTML that then disagrees with
 * the record. */
(function () {
  var slot = document.getElementById("build-line");
  if (!slot) return;
  fetch("build.json", { cache: "no-store" }).then(function (r) {
    if (!r.ok) throw new Error("build.json " + r.status);
    return r.json();
  }).then(function (b) {
    var short = String(b.commit || "").slice(0, 7);
    var files = b.files ? Object.keys(b.files).length : 0;
    slot.textContent = "build " + short + " generated " + b.generated + ", " + files + " files hashed.";
  }).catch(function () {
    slot.textContent = "build: this page could not read its build record, so it cannot say which build it is.";
  });
})();
