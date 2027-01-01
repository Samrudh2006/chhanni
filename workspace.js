/* chhanni workspace: read a pasted header block and put the reading on the page.
 * Every number and every quoted field comes from the header block or from
 * data/dmarc-policies.json; nothing here is typed in. */
(function () {
  "use strict";

  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  function fmtMs(ms) {
    return ms < 1 ? "under 1 ms" : Math.round(ms) + " ms";
  }

  var policies = {};
  var presets = {};
  var runs = [];

  function setStatus(text, bad) {
    var el = document.getElementById("status");
    el.textContent = text;
    el.className = "status" + (bad ? " status-bad" : "");
  }

  function kv(k, v, mono, cls) {
    return "<div class='kv'><div class='k'>" + esc(k) + "</div><div class='v" + (mono ? " mono" : "") +
      (cls ? " " + cls : "") + "'>" + v + "</div></div>";
  }

  function verdictRow(r) {
    var pass = r.aligned;
    return kv("signing domain", esc(r.signatures.map(function (s) { return s.domain || "(none)"; }).join(", ") || "no signature"), true) +
      kv("visible sender", esc(r.from_domain || "(none)"), true, pass ? "v-pass" : "v-bad") +
      kv("policy in force", esc(r.policy.policy || (r.policy.checked ? "no DMARC record" : "not in the policy file")), true,
         r.policy.policy === "none" || !r.policy.policy ? "v-bad" : "v-pass") +
      kv("signature covers From", r.signatures.length
         ? (r.signatures.some(function (s) { return s.covers_from; }) ? "yes" : "no")
         : "no signature", false,
         r.signatures.length && !r.signatures.some(function (s) { return s.covers_from; }) ? "v-bad" : "");
  }

  function render(result, label, ms, hash) {
    var el = document.getElementById("verdict");
    var findings = result.findings.map(function (f) {
      return "<li class='finding sev-" + esc(f.severity) + "'>" +
        "<div class='what'>" + esc(f.what) + "</div>" +
        "<div class='why'>" + esc(f.why) + "</div>" +
        (f.evidence ? "<div class='ev'>" + esc(f.evidence) + "</div>" : "") +
        "</li>";
    }).join("") || "<li class='finding'><div class='what'>nothing to flag</div><div class='why'>the recorded result, " +
      "the signature and the policy agree, and nothing here is worth a reader's attention</div></li>";

    var sigs = result.signatures.map(function (s) {
      return "<tr><td class='mono'>" + esc(s.domain) + "</td><td class='mono'>" + esc(s.algorithm) + "</td>" +
        "<td>" + (s.covers_from ? "yes" : "no") + "</td><td class='mono'>" + esc(s.length_limit || "-") + "</td>" +
        "<td>" + esc(s.signed_headers.length) + " headers</td></tr>";
    }).join("") || "<tr><td colspan='5' class='note'>no DKIM-Signature in this header block</td></tr>";

    var verdicts = result.verdicts.map(function (v) {
      return "<tr><td class='mono'>" + esc(v.method) + "</td><td class='" + (v.result === "pass" ? "v-pass" : "v-bad") +
        "'>" + esc(v.result) + "</td><td class='mono'>" + esc(v.domain || "-") + "</td></tr>";
    }).join("") || "<tr><td colspan='3' class='note'>no Authentication-Results in this header block</td></tr>";

    var policy = result.policy;
    var policyLine = policy.record
      ? "<p class='note'>DMARC record read " + esc(policy.checked || "earlier") + ": <code>" + esc(policy.record) + "</code></p>"
      : "<p class='note'>No DMARC record was found for this sender's domain when the policy file was built" +
        (policy.checked ? " (" + esc(policy.checked) + ")" : "") + ".</p>";
    var spf = policy.spf && policy.spf.record
      ? "<p class='note'>SPF: <code>" + esc(policy.spf.record) + "</code>, " + esc(policy.spf.lookups) +
        " DNS lookups under RFC 7208 4.6.4</p>"
      : "";

    el.className = "verdict has-result";
    el.innerHTML =
      "<p class='stamp" + (result.findings.length ? " stamp-bad" : "") + "'>" + esc(result.headline) + "</p>" +
      "<p class='who'>" + esc(result.from || "no From header") + " &middot; " + esc(result.subject || "no subject") +
      " &middot; " + esc(label) + " &middot; " + esc(fmtMs(ms)) + "</p>" +
      "<div class='grid2'>" + verdictRow(result) + "</div>" +
      "<ul class='findings'>" + findings + "</ul>" +
      "<div class='section-h'>Signatures in this message</div>" +
      "<table class='t'><thead><tr><th>d=</th><th>algorithm</th><th>covers From</th><th>l=</th><th>h=</th></tr></thead><tbody>" +
      sigs + "</tbody></table>" +
      "<div class='section-h'>What the receiver recorded</div>" +
      "<table class='t'><thead><tr><th>method</th><th>result</th><th>domain</th></tr></thead><tbody>" + verdicts + "</tbody></table>" +
      "<div class='section-h'>Policy and path</div>" + policyLine + spf +
      "<p class='note'>" + esc(result.hops) + " Received hops" +
      (result.worst_hop_minutes == null ? "" : ", the slowest taking " + esc(result.worst_hop_minutes) + " minutes") + ".</p>" +
      "<p class='finger'>fingerprint <code>" + esc(hash) + "</code></p>" +
      "<p class='note'>Computed in this tab from the text you pasted. Nothing was uploaded.</p>";
  }

  function renderHistory() {
    var el = document.getElementById("history");
    if (!runs.length) {
      el.innerHTML = "<p class='note'>Nothing yet. A reading appears here with its verdict and its fingerprint.</p>";
      return;
    }
    el.innerHTML = runs.map(function (run, i) {
      return "<button class='run-chip' type='button' data-i='" + i + "'>" +
        "<span class='lbl'>" + esc(run.label) + " - " + esc(run.result.headline) + "</span>" +
        "<span class='meta'>" + esc(run.result.from_domain || "no sender") + " &middot; " + esc(run.result.policy.policy || "no policy") + "</span>" +
        "</button>";
    }).join("");
    Array.prototype.forEach.call(el.querySelectorAll(".run-chip"), function (btn) {
      btn.addEventListener("click", function () {
        var run = runs[Number(btn.dataset.i)];
        render(run.result, run.label, run.ms, run.hash);
      });
    });
  }

  function sha256Hex(text) {
    return crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)).then(function (buf) {
      return Array.prototype.map.call(new Uint8Array(buf), function (b) {
        return b.toString(16).padStart(2, "0");
      }).join("");
    });
  }

  function read(label) {
    var text = document.getElementById("headers").value;
    if (!text.trim()) {
      setStatus("nothing to read: paste a header block first", true);
      return;
    }
    if (!/^[A-Za-z-]+:/m.test(text)) {
      setStatus("that does not look like headers: no field name at the start of a line", true);
      return;
    }
    var started = performance.now();
    var result;
    try {
      result = analyse(text, policies);
    } catch (err) {
      setStatus("could not read that: " + err.message, true);
      return;
    }
    var ms = performance.now() - started;
    sha256Hex(canonical(canonicalMessage(result))).then(function (hash) {
      runs.unshift({ label: label, result: result, ms: ms, hash: hash });
      if (runs.length > 8) { runs.pop(); }
      render(result, label, ms, hash);
      renderHistory();
      document.getElementById("timing").textContent = fmtMs(ms);
      setStatus(label + " read: " + result.findings.length + " finding" + (result.findings.length === 1 ? "" : "s") +
        ", " + result.hops + " hops", false);
    });
  }

  document.getElementById("run").addEventListener("click", function () {
    read(document.getElementById("headers").value.indexOf("\n") === -1 ? "pasted" : "pasted header block");
  });

  document.getElementById("clear").addEventListener("click", function () {
    document.getElementById("headers").value = "";
    document.getElementById("timing").textContent = "";
    setStatus("nothing loaded yet", false);
    document.getElementById("verdict").className = "verdict";
    document.getElementById("verdict").innerHTML =
      "<p class='empty'>The reading appears here: the verdict, what it covers, what is enforcing it, and the evidence for each line.</p>";
  });

  Array.prototype.forEach.call(document.querySelectorAll(".chip"), function (btn) {
    btn.addEventListener("click", function () {
      var name = btn.dataset.preset;
      var preset = presets[name];
      if (!preset) { return; }
      var why = document.getElementById("preset-why");
      if (why) { why.textContent = preset.synthetic ? preset.why : ""; }
      document.getElementById("headers").value = preset.headers;
      setStatus(preset.label + (preset.synthetic ? " loaded (synthetic)" : " loaded"), false);
      read(preset.synthetic ? preset.label + " · synthetic" : preset.label);
    });
  });

  Promise.all([
    fetch("data/dmarc-policies.json", { cache: "no-store" }).then(function (r) { return r.json(); }),
    fetch("data/presets.json", { cache: "no-store" }).then(function (r) { return r.json(); })
  ]).then(function (loaded) {
    policies = loaded[0].domains || loaded[0];
    presets = loaded[1].presets || {};
    setStatus("ready: " + Object.keys(policies).length + " sender policies loaded from " + (loaded[0].checked || "the policy file"), false);
  }).catch(function (err) {
    setStatus("could not load the policy file: " + err.message + " (the reading still works, without policy)", true);
  });
})();

/* The same build line as the landing page, from the same record: one build.json names
 * both pages, so the two cannot claim different builds. */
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
