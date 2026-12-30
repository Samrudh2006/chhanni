/* chhanni's engine, shared by the page and the tests.
 * Pure functions over an email's headers: no DOM, no network, no fetch.
 *
 * It is the same analysis as chhanni.py, written a second time, and the two are
 * compared on the whole pinned corpus by engine_check.py. Where the Python keeps
 * a datetime and the browser keeps an epoch millisecond, the canonical form
 * carries whole minutes, so a difference in how the two format a date cannot
 * masquerade as a difference in the finding.
 */
"use strict";

var KEEP = [
  "dkim-signature", "from", "return-path", "received", "message-id", "date", "subject",
  "arc-seal", "arc-message-signature", "arc-authentication-results", "authentication-results",
  "list-id", "to", "reply-to", "delivered-to", "mime-version", "content-type",
  "x-originating-ip", "x-mailer", "user-agent", "sender"
];

function unfold(value) {
  return String(value || "").replace(/\n[ \t]+/g, " ").trim();
}

/* A pasted header block into {field: [values]}, lowercased keys, folded lines
 * joined, unknown fields kept out of the way but not out of the count. */
function parseHeaders(text) {
  var head = String(text || "").replace(/\r\n/g, "\n").split("\n\n")[0];
  head = head.replace(/\n[ \t]+/g, " ");
  var fields = {}, order = [];
  head.split("\n").forEach(function (line) {
    var at = line.indexOf(":");
    if (at < 1) return;
    var key = line.slice(0, at).trim().toLowerCase();
    var value = line.slice(at + 1).trim();
    if (KEEP.indexOf(key) === -1) return;
    if (!fields[key]) { fields[key] = []; order.push(key); }
    fields[key].push(value);
  });
  return { fields: fields, order: order };
}

function tagsOf(value) {
  var out = {};
  unfold(value).split(";").forEach(function (part) {
    var at = part.indexOf("=");
    if (at < 1) return;
    out[part.slice(0, at).trim().toLowerCase()] = part.slice(at + 1).trim();
  });
  return out;
}

function domainOf(address) {
  var text = unfold(address);
  if (!text) return "";
  var m = text.match(/[<\s]([^<>@\s]+@[^<>\s]+)>?\s*$/) || text.match(/([^<>@\s]+@[^<>\s]+)/);
  if (!m) return "";
  return m[1].split("@").pop().toLowerCase().replace(/[ >]+$/, "").replace(/\.$/, "");
}

/* Last two labels, as the Python does, and for the same stated reason: a real
 * public-suffix list is a moving file, so alignment is reported as "aligned by
 * last two labels" rather than as an alignment verdict. */
function orgDomain(domain) {
  var parts = String(domain || "").toLowerCase().split(".").filter(Boolean);
  return parts.length >= 2 ? parts.slice(-2).join(".") : parts.join(".");
}

function parseAuthResults(values) {
  var out = [];
  (values || []).forEach(function (raw) {
    var body = unfold(raw).replace(/^\s*\S+\s*;\s*/, "");
    body.split(";").forEach(function (clause) {
      clause = clause.trim();
      var m = clause.match(/^([a-z0-9-]+)\s*=\s*([a-z]+)/i);
      if (!m) return;
      var dom = clause.match(/(?:smtp\.mailfrom|header\.d|header\.i|smtp\.helo)\s*=\s*([^\s;]+)/i);
      var reason = clause.match(/reason\s*=\s*([^;]+)/i);
      out.push({
        method: m[1].toLowerCase(),
        result: m[2].toLowerCase(),
        domain: dom ? dom[1].replace(/[<>]/g, "").split("@").pop().toLowerCase() : "",
        reason: reason ? reason[1].trim() : ""
      });
    });
  });
  return out;
}

/* One rule for a Received date, the same expression as chhanni.RECEIVED_DATE:
 * weekday ignored, numeric offset required, epoch computed from the components so
 * neither engine is guessing at a format the other might not accept. */
var RECEIVED_DATE = /(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+([+-])(\d{2})(\d{2})/;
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
    var by = text.match(/\bby\s+([^\s;]+)/i);
    hops.push({ raw: text, at: at, by: by ? by[1] : "" });
  });
  hops.reverse();
  var delays = [];
  for (var i = 1; i < hops.length; i++) {
    var a = hops[i - 1].at, b = hops[i].at;
    // whole seconds, as the Python does: the canonical form carries the integer
    if (a !== null && b !== null) delays.push(Math.round((b - a) / 1000));
  }
  return { hops: hops, delays: delays };
}

/* One message's headers in, the findings out. The order of the finding ids is
 * fixed, so the canonical form is stable and the two engines can be compared. */
function analyse(text, policies) {
  return analyseHeaders(parseHeaders(text).fields, policies);
}

/* The same analysis over a header map, which is the form the corpus stores and
 * the form the two engines are compared on. */
function analyseHeaders(h, policies) {
  policies = policies || {};
  var from = (h["from"] || [""])[0];
  var fromDomain = domainOf(from);
  var returnPath = domainOf((h["return-path"] || [""])[0]);
  var verdicts = parseAuthResults(h["authentication-results"]);
  var chain = receivedChain(h["received"]);

  var signatures = (h["dkim-signature"] || []).map(function (raw) {
    var t = tagsOf(raw);
    var signed = String(t.h || "").split(":").map(function (s) { return s.trim().toLowerCase(); }).filter(Boolean);
    return {
      domain: String(t.d || "").toLowerCase(),
      selector: t.s || "",
      algorithm: String(t.a || "").toLowerCase(),
      canonicalization: String(t.c || "").toLowerCase(),
      signed_headers: signed,
      covers_from: signed.indexOf("from") !== -1,
      length_limit: t.l || null,
      identity: String(t.i || "").toLowerCase()
    };
  });

  var findings = [];
  var dkimVerdicts = verdicts.filter(function (v) { return v.method === "dkim"; });
  var spfVerdicts = verdicts.filter(function (v) { return v.method === "spf"; });
  var passing = dkimVerdicts.filter(function (v) { return v.result === "pass"; });

  if (!verdicts.length) {
    findings.push({ id: "no-verdict", severity: "high",
      what: "no Authentication-Results header at all",
      why: "nothing in this message records whether the receiver checked the sender, so any claim about it is a guess" });
  }
  if (passing.length && signatures.length && !signatures.some(function (s) { return s.covers_from; })) {
    findings.push({ id: "pass-without-from", severity: "high",
      what: "dkim=pass, but no signature covers the From header",
      why: "the signature is valid over whatever its h= tag names; with From absent a forwarder or a " +
           "rewriting gateway can change the visible sender and the signature still verifies",
      evidence: signatures.slice(0, 3).map(function (s) {
        return "d=" + s.domain + " h=" + s.signed_headers.slice(0, 6).join(":");
      }).join("; ") });
  }
  signatures.forEach(function (s) {
    if (s.length_limit) findings.push({ id: "length-limit", severity: "medium",
      what: "signature has l=" + s.length_limit,
      why: "l= signs only the first N bytes of the body, so anything appended after that is unsigned " +
           "and the signature still passes" });
    if (s.algorithm.indexOf("sha1") !== -1) findings.push({ id: "weak-hash", severity: "medium",
      what: "signature uses " + s.algorithm,
      why: "SHA-1 in DKIM is deprecated; a collision is not practical for most attackers but a " +
           "receiver is entitled to treat this signature as worth less" });
  });

  var dkimDomains = {};
  signatures.forEach(function (s) { if (s.domain) dkimDomains[s.domain] = true; });
  var aligned = fromDomain && Object.keys(dkimDomains).some(function (d) {
    return orgDomain(d) === orgDomain(fromDomain);
  });
  if (passing.length && fromDomain && Object.keys(dkimDomains).length && !aligned) {
    findings.push({ id: "misaligned", severity: "high",
      what: "dkim=pass for " + Object.keys(dkimDomains).sort().join(", ") + " but From is " + fromDomain,
      why: "a valid signature for another domain authenticates that domain, not the one the reader sees; " +
           "DMARC alignment is what turns a pass into a claim about the sender" });
  }
  if (spfVerdicts.length && fromDomain && returnPath && orgDomain(returnPath) !== orgDomain(fromDomain)) {
    findings.push({ id: "spf-misaligned", severity: "medium",
      what: "envelope is " + returnPath + ", From is " + fromDomain,
      why: "SPF authenticates the envelope, so a pass here does not vouch for the visible sender unless " +
           "the two domains align" });
  }

  var entry = policies[fromDomain] || {};
  var dmarcInfo = entry.dmarc || {};
  var spfInfo = entry.spf || {};
  var dmarc = dmarcInfo.policy || null;
  if (!entry || !Object.keys(entry).length) {
    findings.push({ id: "no-policy", severity: "medium",
      what: "no DMARC policy known for " + (fromDomain || "the From domain"),
      why: "this domain is not in the policy file and the page queried no DNS for it, so whether a policy exists is unknown here; a domain with none gives a receiver no instruction to act on a failing message" });
  } else if (dmarc === "none") {
    findings.push({ id: "policy-none", severity: "high",
      what: "DMARC for " + fromDomain + " is p=none",
      why: "p=none asks receivers to report and to deliver anyway, so every pass in this message is advisory: " +
           "a forged message from this domain is not blocked by DMARC" });
  }
  if (dmarcInfo.subdomain_policy === "none") findings.push({ id: "subdomain-none", severity: "medium",
    what: "sp=none: subdomains of " + fromDomain + " are not enforced",
    why: "the parent policy does not cover subdomains here, so mail from a subdomain is unprotected" });
  if (dmarcInfo.pct != null && String(dmarcInfo.pct) !== "100") findings.push({ id: "partial-pct", severity: "medium",
    what: "pct=" + String(dmarcInfo.pct) + ": the policy applies to only part of the mail",
    why: "a pct below 100 leaves a share of failing messages to be delivered" });

  if (spfInfo.lookups != null && spfInfo.lookups > 10) findings.push({ id: "spf-budget", severity: "high",
    what: "the SPF record costs " + spfInfo.lookups + " DNS lookups",
    why: "RFC 7208 4.6.4 makes more than 10 a permanent error, so receivers are entitled to fail the " +
         "message without evaluating it" });
  else if (spfInfo.lookups === 10) findings.push({ id: "spf-budget-edge", severity: "medium",
    what: "the SPF record sits exactly on the 10-lookup limit",
    why: "one more include on this record and every receiver that enforces the limit starts failing it" });

  var worst = chain.delays.length ? Math.max.apply(null, chain.delays) : null;
  var worstSeconds = worst;
  if (worst !== null && worst >= 60) findings.push({ id: "slow-hop", severity: "low",
    what: "a hop took " + worst + " seconds",
    why: "long queues are ordinary, but a delay of hours between the first and last hop is worth a look " +
         "when the message is unexpected" });

  var rank = { high: 0, medium: 1, low: 2 };
  // rank[severity] is 0 for high, and 0 is falsy in JavaScript: a || here would
  // sort every high finding to the end, which is how the two engines disagreed on
  // the order of one message out of 2,328
  findings.sort(function (a, b) {
    var ra = rank[a.severity] == null ? 3 : rank[a.severity];
    var rb = rank[b.severity] == null ? 3 : rank[b.severity];
    return ra - rb;
  });

  return {
    from: from,
    from_domain: fromDomain,
    return_path: returnPath,
    subject: (h["subject"] || [""])[0],
    date: (h["date"] || [""])[0],
    verdicts: verdicts,
    signatures: signatures,
    aligned: !!aligned,
    policy: {
      policy: dmarc,
      subdomain_policy: dmarcInfo.subdomain_policy || null,
      pct: dmarcInfo.pct == null ? null : String(dmarcInfo.pct),
      record: dmarcInfo.record || null,
      spf: spfInfo,
      checked: entry.checked || null
    },
    hops: chain.hops.length,
    worst_hop_minutes: worst === null ? null : Math.round(worst / 6) / 10,
    worst_hop_seconds: worstSeconds,
    findings: findings,
    headline: headline(findings, passing, dmarc)
  };
}

function headline(findings, passing, dmarc) {
  var ids = {};
  findings.forEach(function (f) { ids[f.id] = true; });
  if (ids["misaligned"] || ids["pass-without-from"]) return "passes, and the pass does not mean what it looks like";
  if (ids["policy-none"]) return "passes, and nothing is enforcing it";
  if (ids["no-verdict"]) return "nothing here records a verdict";
  if (passing.length && (dmarc === "quarantine" || dmarc === "reject")) {
    return "passes, and the domain's policy would have caught a forgery";
  }
  return "passes, with the caveats listed";
}

/* The canonical form of one message's analysis: the fields that are findings,
 * in a fixed order, integers where the Python keeps a float. */
function canonicalMessage(result) {
  return {
    from_domain: result.from_domain,
    return_path: result.return_path,
    aligned: result.aligned ? 1 : 0,
    policy: result.policy.policy,
    subdomain_policy: result.policy.subdomain_policy,
    pct: result.policy.pct,
    spf_lookups: result.policy.spf && result.policy.spf.lookups != null ? result.policy.spf.lookups : null,
    hops: result.hops,
    worst_hop_seconds: result.worst_hop_seconds == null ? null : result.worst_hop_seconds,
    findings: result.findings.map(function (f) { return [f.id, f.what || null]; }),
    signatures: result.signatures.map(function (s) {
      return [s.domain, s.algorithm, s.covers_from ? 1 : 0, s.length_limit || ""];
    }),
    verdicts: result.verdicts.map(function (v) { return [v.method, v.result, v.domain]; })
  };
}

/* The corpus fingerprint: every message's canonical analysis, hashed. */
function corpusFigures(messages, policies) {
  return messages.map(function (m) { return canonicalMessage(analyseHeaders(m, policies)); });
}

function canonical(value) {
  if (Array.isArray(value)) return "[" + value.map(canonical).join(",") + "]";
  if (value && typeof value === "object") {
    return "{" + Object.keys(value).sort().map(function (k) {
      return JSON.stringify(k) + ":" + canonical(value[k]);
    }).join(",") + "}";
  }
  return JSON.stringify(value === undefined ? null : value);
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    analyse: analyse, analyseHeaders: analyseHeaders, receivedChain: receivedChain, parseHeaders: parseHeaders, canonical: canonical,
    corpusFigures: corpusFigures, canonicalMessage: canonicalMessage,
    domainOf: domainOf, orgDomain: orgDomain
  };
}
