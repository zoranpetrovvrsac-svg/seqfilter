"use strict";
/* seqfilter-gate console. All text from the server is inserted with textContent. */

const RANK = { viewer: 0, editor: 1, approver: 2, admin: 3 };
let me = null;

function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid === null || kid === undefined || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
const SVG = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, v);
  for (const kid of kids) el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  return el;
}

async function api(path, body) {
  const opts = body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json", "X-Seqfilter": "1" }, body: JSON.stringify(body) };
  const r = await fetch(path, opts);
  let data = null;
  try { data = await r.json(); } catch (e) { data = {}; }
  if (r.status === 401 && path !== "/api/login") { me = null; showLogin(); throw new Error("signed out"); }
  if (!r.ok) throw new Error(data.error || data.result || `HTTP ${r.status}`);
  return data;
}

const fmt = {
  int: n => Number(n || 0).toLocaleString("en-US"),
  gb: b => (b / 1e9 >= 100 ? (b / 1e9).toFixed(0) : (b / 1e9).toFixed(2)) + " GB",
  bytes: b => b >= 1e9 ? (b / 1e9).toFixed(2) + " GB" : b >= 1e6 ? (b / 1e6).toFixed(1) + " MB" : (b / 1e3).toFixed(0) + " KB",
  pct: x => (100 * x).toFixed(1) + "%",
  money: (x, cur) => (cur ? cur + " " : "") + Math.round(x).toLocaleString("en-US"),
  time: t => new Date(t * 1000).toLocaleString("en-GB", { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }),
  ago: t => { const d = Date.now() / 1000 - t; return d < 90 ? Math.round(d) + " s ago" : d < 5400 ? Math.round(d / 60) + " min ago" : Math.round(d / 3600) + " h ago"; },
};

const main = () => document.getElementById("main");
let timer = null;

/* ------------------------------------------------------------------ sign-in */
let signIn = { company: null, sso: null, local: true, require_2fa: false };

function loginShell(...content) {
  clearInterval(timer);
  document.getElementById("top").hidden = true;
  main().replaceChildren(h("div", { class: "login" },
    h("div", { class: "panel" }, h("div", { class: "brand" }, h("span", { class: "mark" }), "seqfilter-gate ", h("span", { class: "muted", text: "console" })), ...content)));
}

function showLogin(message) {
  const err = h("div", { class: "error", hidden: !message, text: message || "" });
  const parts = [];
  const external = signIn.company || signIn.sso;
  if (signIn.company) {
    parts.push(h("a", { class: "button primary wide", href: "/api/oidc/start", text: signIn.company }));
  }
  if (signIn.sso) {
    parts.push(h("a", { class: "button primary wide", href: "/api/sso/start", text: signIn.sso }));
  }
  if (external && signIn.local) parts.push(h("div", { class: "or muted", text: "or with a console account" }));
  if (signIn.local) {
    const user = h("input", { type: "text", id: "u", autocomplete: "username", autofocus: !external });
    const pw = h("input", { type: "password", id: "p", autocomplete: "current-password" });
    parts.push(h("form", { onsubmit: async e => {
        e.preventDefault();
        try {
          const r = await api("/api/login", { user: user.value, password: pw.value });
          if (r.need === "code") return showCode();
          if (r.need === "setup") return showSetup(true);
          me = r.user; start();
        } catch (x) { err.textContent = x.message; err.hidden = false; pw.value = ""; }
      } },
      h("label", { for: "u", text: "User name" }), user,
      h("label", { for: "p", text: "Password" }), pw,
      h("button", { class: external ? "" : "primary", type: "submit", text: "Sign in" })));
  }
  parts.push(err);
  loginShell(...parts);
}

function codeInput() {
  return h("input", { type: "text", id: "code", inputmode: "numeric", autocomplete: "one-time-code",
                      maxlength: "7", pattern: "[0-9 ]*", autofocus: true });
}

function showCode() {
  const err = h("div", { class: "error", hidden: true });
  const code = codeInput();
  loginShell(h("form", { onsubmit: async e => {
      e.preventDefault();
      try { const r = await api("/api/login/code", { code: code.value }); me = r.user; start(); }
      catch (x) {
        if (/sign in again/.test(x.message)) return showLogin(x.message);
        err.textContent = x.message; err.hidden = false; code.value = ""; code.focus();
      }
    } },
    h("p", { text: "Enter the 6-digit code from your authenticator app." }),
    h("label", { for: "code", text: "Code" }), code,
    h("button", { class: "primary", type: "submit", text: "Continue" }), err,
    h("p", {}, h("a", { href: "#", text: "Back", onclick: e => { e.preventDefault(); showLogin(); } }))));
}

async function showSetup(required) {
  const err = h("div", { class: "error", hidden: true });
  let k;
  try { k = await api("/api/2fa/begin", {}); } catch (x) { return required ? showLogin(x.message) : main().replaceChildren(h("div", { class: "error", text: x.message })); }
  const code = codeInput();
  const form = h("form", { class: "setup", onsubmit: async e => {
      e.preventDefault();
      try {
        const r = await api("/api/2fa/confirm", { code: code.value });
        me = r.user;
        if (required) start(); else { location.hash = "#account"; route(); }
      } catch (x) { err.textContent = x.message; err.hidden = false; code.value = ""; code.focus(); }
    } },
    h("h2", { text: "Set up two-factor sign-in" }),
    required ? h("p", { class: "muted", text: "This console requires a code from an authenticator app in addition to the password." }) : null,
    h("ol", {},
      h("li", { text: "Open Microsoft Authenticator, Google Authenticator or a similar app on your phone and add an account (choose “enter a setup key” or “other account”)." }),
      h("li", {}, "Enter this key (time-based):", h("div", { class: "key mono", text: k.key })),
      h("li", { text: "Type the 6-digit code the app shows:" })),
    h("p", { class: "muted" }, "On a phone, you can also ", h("a", { href: k.uri, text: "open the key directly in the app" }), "."),
    h("label", { for: "code", text: "Code" }), code,
    h("button", { class: "primary", type: "submit", text: "Turn on two-factor sign-in" }), err);
  if (required) loginShell(form); else main().replaceChildren(h("div", { class: "panel narrow" }, form));
}

/* ------------------------------------------------------------------ account */
async function account() {
  const r = await api("/api/me");
  const u = r.user;
  const rows = [h("dt", { text: "User" }), h("dd", { text: u.name }), h("dt", { text: "Role" }), h("dd", { text: u.role }),
    h("dt", { text: "Signs in with" }), h("dd", { text: u.source === "oidc" ? "company account" : "console password" })];
  const body = [h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "Your account" }))),
    h("div", { class: "panel narrow" }, h("dl", { class: "facts" }, rows))];
  if (u.source === "oidc") {
    body.push(h("p", { class: "muted", text: "Password, two-factor sign-in and your role are managed by your company account; the role follows your groups at every sign-in." }));
  } else if (u.two_factor) {
    body.push(h("div", { class: "panel narrow" }, h("span", { class: "pill good", text: "Two-factor sign-in is on" }),
      h("p", { class: "muted", text: "Lost your phone? An administrator can reset it: seqfilter-console user reset-2fa NAME." })));
  } else {
    const b = h("button", { class: "primary", text: "Set up two-factor sign-in" });
    b.onclick = () => showSetup(false);
    body.push(h("div", { class: "panel narrow" }, h("span", { class: "pill warn", text: "Two-factor sign-in is off" }),
      h("p", { text: "Protect your account with a code from an authenticator app in addition to your password." }), b));
  }
  main().replaceChildren(...body);
}

/* ------------------------------------------------------------------ overview */
const sourceRank = s => ["silent", "flood", "waiting", "ok"].indexOf(s.state);

async function overview() {
  const [o, hist] = await Promise.all([api("/api/overview"), api("/api/history?minutes=60")]);
  const st = o.stats;
  const kids = [h("div", { class: "page-head" },
    h("div", {}, h("h1", { text: "Overview" }), h("div", { class: "muted", text: st ? `Gateway running since ${fmt.time(st.started)} · updated ${fmt.ago(st.updated)}` : "" })),
    siemPill(o))];
  if (o.warnings.length) kids.push(h("ul", { class: "warnings" }, o.warnings.map(w => h("li", { text: w }))));
  if (st) {
    const r = o.rates;
    kids.push(h("div", { class: "grid kpis" },
      kpi("Received", fmt.gb(st.in_bytes), `${fmt.int(st.in_msgs)} messages`),
      kpi("Sent to the SIEM", fmt.gb(st.siem_bytes), `${fmt.int(st.siem_msgs)} messages`),
      kpi("Kept out of the SIEM", fmt.pct(r.share_kept_out), `${fmt.gb(st.dropped_bytes)} · ${fmt.int(st.dropped_msgs)} messages`),
      r.avoided_gb_per_day === undefined
        ? kpi("Volume avoided", fmt.gb(Math.max(st.in_bytes - st.siem_bytes, 0)), "per day and per year after one hour of running", true)
        : r.saving_per_year !== undefined
        ? kpi("Estimated saving per year", fmt.money(r.saving_per_year, o.currency), `${r.avoided_gb_per_day.toFixed(1)} GB/day not ingested at ${o.price_per_gb}/GB`, true)
        : kpi("Volume avoided", `${r.avoided_gb_per_day.toFixed(1)} GB/day`, "set stats.price_per_gb to see money", true)));
  }
  kids.push(h("div", { class: "grid two" },
    h("div", { class: "panel chart" }, h("h2", { text: "Throughput, last hour" }),
      h("div", { class: "legend" }, h("span", { class: "l-in", text: "received" }), h("span", { class: "l-siem", text: "sent to the SIEM" })),
      chart(hist)),
    h("div", { class: "panel" }, h("h2", { text: "Setup" }), h("dl", { class: "facts" },
      h("dt", { text: "Input format" }), h("dd", { text: o.format }),
      h("dt", { text: "SIEM" }), h("dd", { text: o.siem.type ? `${o.siem.type} · ${o.siem.url}` : (o.siem.url || "-") }),
      st && st.ha ? [h("dt", { text: "Role" }), h("dd", { text: st.ha === "active" ? "active: has the shared address"
        : "standby: the other gateway receives the logs" })] : null,
      o.siem.index ? [h("dt", { text: "Index" }), h("dd", { text: o.siem.index })] : null,
      st ? [h("dt", { text: "Queued for the SIEM" }), h("dd", { text: fmt.bytes(st.siem_queue_bytes || 0) }),
            h("dt", { text: "Delivered" }), h("dd", { text: fmt.int(st.siem_delivered_msgs ?? st.siem_msgs) + " messages" }),
            h("dt", { text: "Lost / rejected" }), h("dd", { text: `${fmt.int(st.siem_lost_msgs)} / ${fmt.int(st.siem_rejected_msgs)}` }),
            h("dt", { text: "Archived" }), h("dd", { text: fmt.int(st.archive_msgs) + " messages" })] : null,
      st && st.outputs && st.outputs.length > 1 ? [h("dt", { text: "Destinations" }), h("dd", {},
        st.outputs.map(d => h("div", { class: "dest" },
          h("span", { class: `pill ${d.connected === false ? "bad" : "good"}`, text: d.connected === false ? "down" : "ok" }),
          ` ${d.url} · ${d.what === "everything" ? "every message" : "filtered"} · ${fmt.int(d.delivered)} delivered` +
          (d.lost ? ` · ${fmt.int(d.lost)} lost` : ""))))] : null,
      st && st.rollups && st.rollups.length ? [h("dt", { text: "Roll-ups" }), h("dd", {},
        st.rollups.map(r => h("div", { class: "dest", text: `${r.name} · ${fmt.int(r.msgs)} messages · summaries sent: ${fmt.int(r.summaries)}` })))] : null,
      st && st.sources && st.sources.length ? [h("dt", { text: "Sources" }), h("dd", {},
        [...st.sources].sort((a, b) => sourceRank(a) - sourceRank(b)).slice(0, 20).map(s => h("div", { class: "dest" },
          h("span", { class: `pill ${s.state === "ok" ? "good" : s.state === "waiting" ? "warn" : "bad"}`, text: s.state }),
          ` ${s.name} · ${fmt.int(s.msgs)} messages` + (s.over_limit ? ` · ${fmt.int(s.over_limit)} over the limit` : ""))),
        st.sources.length > 20 ? h("div", { text: `and ${st.sources.length - 20} more` }) : null)] : null))));
  const rulesBox = h("div", { class: "panel" });
  kids.push(rulesBox);
  main().replaceChildren(...kids);
  ruleCounts(rulesBox, ruleCounts.period || "today").catch(() => rulesBox.remove());
}

function bar(frac) {          /* width set from script: the page's CSP forbids style attributes */
  const b = h("div", { class: "bar" });
  b.style.width = (100 * Math.max(0, Math.min(1, frac))).toFixed(1) + "%";
  return h("div", { class: "bartrack" }, b);
}

const PERIODS = [["today", "Today"], ["7d", "7 days"], ["30d", "30 days"], ["running", "Since the gateway started"]];
async function ruleCounts(box, period) {
  ruleCounts.period = period;
  const d = await api("/api/rules/counts?period=" + period);
  if (!d.available) { box.remove(); return; }
  const tabs = h("div", { class: "seg" }, PERIODS.map(([p, t]) => {
    const b = h("button", { class: p === period ? "on" : "", text: t });
    b.onclick = () => ruleCounts(box, p);
    return b;
  }));
  const max = Math.max(1, ...d.rules.map(r => r.bytes));
  const rows = d.rules.map(r => h("tr", {},
    h("td", { class: "num", text: r.rule ? "#" + r.rule : "" }),
    h("td", {}, h("code", { text: r.label, title: d.rule_texts[r.rule] || "" })),
    h("td", { class: "num", text: fmt.bytes(r.bytes) }),
    h("td", { class: "num", text: fmt.int(r.msgs) }),
    h("td", { class: "barcell" }, bar(r.bytes / max), h("span", { text: fmt.pct(r.share) })),
    h("td", { class: "num", text: r.value === null ? "" : fmt.money(r.value, d.currency) })));
  box.replaceChildren(
    h("div", { class: "panel-head" }, h("h2", { text: "What each drop rule keeps out" }), tabs),
    d.rules.length ? h("table", { class: "grid-t" },
      h("thead", {}, h("tr", {}, [["Rule", "num"], ["Matches"], ["Kept out", "num"], ["Messages", "num"], ["Share"],
        [d.rules.some(r => r.value !== null) ? "Value" : "", "num"]].map(([t, c]) => h("th", { text: t, class: c })))),
      h("tbody", {}, rows)) : h("div", { class: "muted", text: "Nothing dropped in this period yet." }),
    h("div", { class: "note", text: (d.checked_one_in > 1 ? `Split between the rules from a random 1 in ${d.checked_one_in} of the dropped messages; ` +
      "the totals are exact. " : "") + "A message matching several rules counts for the first one. Hover a rule to see it in full." }));
}

function kpi(label, value, sub, hero) {
  return h("div", { class: "kpi" + (hero ? " hero" : "") }, h("div", { class: "label", text: label }),
    h("div", { class: "value", text: value }), h("div", { class: "sub", text: sub }));
}

function siemPill(o) {
  const st = o.stats;
  if (!st) return h("span", { class: "pill neutral", text: "No data" });
  if (o.stale) return h("span", { class: "pill bad", text: "Gateway not reporting" });
  if (st.siem_connected === false) return h("span", { class: "pill warn", text: "SIEM unreachable · queuing" });
  if (st.siem_connected === true) return h("span", { class: "pill good", text: "SIEM connected" });
  return h("span", { class: "pill good", text: "Gateway running" });
}

function chart(rows) {
  const W = 560, H = 230, L = 52, R = 12, T = 24, B = 28;
  const svg = s("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "Throughput in MB/s over the last hour" });
  if (rows.length < 2) {
    svg.append(s("text", { x: W / 2, y: H / 2, "text-anchor": "middle", fill: "currentColor", opacity: ".6", "font-size": "13" }, "Collecting data…"));
    return svg;
  }
  const t0 = rows[0].ts, t1 = rows[rows.length - 1].ts;
  const ymax = niceMax(Math.max(...rows.map(r => r.in_mb_s)));
  const X = t => L + (t - t0) / Math.max(t1 - t0, 1) * (W - L - R);
  const Y = v => T + (1 - v / ymax) * (H - T - B);
  const grid = s("g", {});
  for (let i = 0; i <= 4; i++) {
    const v = ymax * i / 4, y = Y(v);
    grid.append(s("line", { x1: L, x2: W - R, y1: y, y2: y, stroke: "currentColor", opacity: ".12" }),
      s("text", { x: L - 8, y: y + 4, "text-anchor": "end", "font-size": "11", fill: "currentColor", opacity: ".6" }, v.toFixed(v < 10 ? 1 : 0)));
  }
  grid.append(s("text", { x: L - 8, y: 12, "text-anchor": "end", "font-size": "11", fill: "currentColor", opacity: ".6" }, "MB/s"));
  for (const [t, anchor] of [[t0, "start"], [(t0 + t1) / 2, "middle"], [t1, "end"]]) {
    grid.append(s("text", { x: X(t), y: H - 8, "text-anchor": anchor, "font-size": "11", fill: "currentColor", opacity: ".6" },
      new Date(t * 1000).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" })));
  }
  const area = key => `M${X(t0)},${Y(0)} ` + rows.map(r => `L${X(r.ts).toFixed(1)},${Y(r[key]).toFixed(1)}`).join(" ") + ` L${X(t1)},${Y(0)} Z`;
  svg.append(grid,
    s("path", { d: area("in_mb_s"), class: "a-in" }),
    s("path", { d: area("siem_mb_s"), class: "a-siem" }));
  return svg;
}
function niceMax(v) {
  if (v <= 0) return 1;
  const p = Math.pow(10, Math.floor(Math.log10(v)));
  for (const m of [1, 2, 2.5, 5, 10]) if (v <= m * p) return m * p;
  return 10 * p;
}

/* ------------------------------------------------------------------ rules */
let draft = null;             /* { keep: current => suggested, comment } */
async function rules() {
  const cur = await api("/api/rules");
  const packList = await api("/api/packs").catch(() => []);
  const keep = h("textarea", { id: "keep", spellcheck: "false" }); keep.value = cur.keep_always.trim();
  const drop = h("textarea", { id: "drop", spellcheck: "false" }); drop.value = cur.drop.trim();
  const result = h("div", {});
  const err = h("div", { class: "error", hidden: true });
  const comment = h("input", { type: "text", placeholder: "Reason for the change (required)", id: "comment" });
  const propose = h("button", { class: "primary", text: "Propose change", disabled: RANK[me.role] < RANK.editor });
  const test = h("button", { text: "Test on sample" });
  const changed = () => keep.value.trim() !== cur.keep_always.trim() || drop.value.trim() !== cur.drop.trim();
  async function runTest() {
    err.hidden = true; test.disabled = true; test.textContent = "Testing…";
    try { result.replaceChildren(testResult(await api("/api/rules/test", { keep_always: keep.value, drop: drop.value }))); }
    catch (x) { err.textContent = x.message; err.hidden = false; result.replaceChildren(); }
    finally { test.disabled = false; test.textContent = "Test on sample"; }
  }
  test.addEventListener("click", runTest);
  const pick = h("select", { id: "pack", "aria-label": "Start from a ready rule pack" },
    h("option", { value: "", text: "Start from a ready pack…" }),
    ...packList.map(p => h("option", { value: p.name, disabled: p.format !== cur.format,
      text: p.title + (p.format !== cur.format ? ` (needs input format ${p.format})` : "") })));
  const packNote = h("div", { class: "note", hidden: true });
  pick.addEventListener("change", () => {
    const p = packList.find(x => x.name === pick.value);
    if (!p) return;
    keep.value = p.keep_always; drop.value = p.drop;
    packNote.textContent = `Loaded “${p.title}”. ${p.notes} Nothing changes until you propose it and an approver approves.`;
    packNote.hidden = false;
    if (!comment.value) comment.value = `Rules from the ${p.name} pack`;
    runTest();
  });
  propose.addEventListener("click", async () => {
    err.hidden = true;
    if (!changed()) { err.textContent = "Nothing changed: edit a rule first."; err.hidden = false; return; }
    try {
      const r = await api("/api/changes", { keep_always: keep.value, drop: drop.value, comment: comment.value });
      location.hash = "#changes"; flash = `Change #${r.id} proposed. A second person with the approver role must approve it.`;
    } catch (x) { err.textContent = x.message; err.hidden = false; }
  });
  main().replaceChildren(
    h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "Rules" }),
      h("div", { class: "muted", text: "A message goes to the SIEM if it matches “keep always”, or if it does not match “drop”. Everything is archived." })),
      packList.length ? pick : ""),
    packNote,
    h("div", { class: "grid two" },
      h("div", { class: "panel" }, h("label", { class: "field", for: "keep" }, "Keep always ", h("span", { class: "muted", text: "· always sent to the SIEM" })), keep),
      h("div", { class: "panel" }, h("label", { class: "field", for: "drop" }, "Drop ", h("span", { class: "muted", text: "· kept out of the SIEM, archive only" })), drop)),
    h("div", { class: "panel" },
      h("div", { class: "row" }, test, h("span", { class: "spacer" }), comment, propose),
      h("div", { class: "note", text: `Format: ${cur.format}. Syntax: = != < <= > >= IN (…) LIKE '%…' IS EMPTY (kv and cef also have syslog.severity, syslog.facility and line, the whole message), combined with AND, OR, NOT and parentheses.` }),
      err, result));
  comment.style.maxWidth = "340px";
  if (draft) {                /* a change suggested by another page */
    keep.value = draft.keep(cur.keep_always); comment.value = draft.comment; draft = null;
  }
  runTest();
}

function testResult(r) {
  const siemShare = r.bytes ? r.to_siem_bytes / r.bytes : 0;
  const bar = h("div", { class: "split" });
  const a = h("div", { class: "siem", text: siemShare > 0.08 ? fmt.pct(siemShare) + " to SIEM" : "" });
  const b = h("div", { class: "kept", text: 1 - siemShare > 0.08 ? fmt.pct(1 - siemShare) + " kept out" : "" });
  a.style.flex = String(siemShare); b.style.flex = String(1 - siemShare);
  bar.append(a, b);
  const groups = { "Kept out of the SIEM": r.examples_kept_out, "Rescued by keep always": r.examples_rescued, "Sent to the SIEM": r.examples_to_siem };
  const list = h("div", {});
  const tabs = h("div", { class: "tabs" });
  const show = (name, btn) => {
    for (const x of tabs.children) x.classList.toggle("on", x === btn);
    const ex = groups[name];
    list.replaceChildren(...(ex.length ? ex.map(l => h("pre", { text: l })) : [h("div", { class: "note", text: "None in the sample." })]));
  };
  for (const name of Object.keys(groups)) {
    const btn = h("button", { text: `${name} (${name.startsWith("Kept") ? r.kept_out : name.startsWith("Rescued") ? r.rescued : r.to_siem})` });
    btn.addEventListener("click", () => show(name, btn));
    tabs.append(btn);
  }
  show("Kept out of the SIEM", tabs.children[0]);
  return h("div", { class: "examples" },
    h("h2", { text: `Result on sample ${r.sample || ""}` }), bar,
    h("div", { class: "stats-row" },
      h("div", {}, h("b", { text: fmt.int(r.messages) }), "messages in sample"),
      h("div", {}, h("b", { text: fmt.int(r.to_siem) }), "to the SIEM"),
      h("div", {}, h("b", { text: fmt.int(r.kept_out) }), "kept out"),
      h("div", {}, h("b", { text: fmt.int(r.rescued) }), "rescued by keep always")),
    h("div", { class: "examples" }, tabs, list));
}

/* ------------------------------------------------------------------ changes */
let flash = "";
async function changes() {
  const list = await api("/api/changes");
  updateBadge(list);
  const kids = [h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "Changes" }),
    h("div", { class: "muted", text: "Every rule change is proposed, tested, and approved by a second person before it goes live." })))];
  if (flash) { kids.push(h("ul", { class: "warnings" }, h("li", { text: flash }))); flash = ""; }
  if (!list.length) kids.push(h("div", { class: "panel muted", text: "No changes yet. Edit the rules on the Rules page and propose a change." }));
  for (const c of list) kids.push(changeCard(c));
  main().replaceChildren(...kids);
}

function changeCard(c) {
  const status = { pending: ["warn", "Waiting for approval"], applied: ["good", "Applied"], rejected: ["bad", "Rejected"], failed: ["bad", "Failed"] }[c.status];
  const ts = c.test_summary || {};
  const card = h("div", { class: `panel change ${c.status}` },
    h("div", { class: "head" }, h("b", { text: `#${c.id}` }), h("span", { class: `pill ${status[0]}`, text: status[1] }),
      h("span", { class: "muted", text: `proposed by ${c.author} · ${fmt.time(c.created)}` })),
    h("div", { text: c.comment }),
    h("div", { class: "diff" },
      h("span"), h("span", { class: "h", text: "Before" }), h("span", { class: "h", text: "After" }),
      diffRow("Keep always", c.old_keep, c.new_keep), diffRow("Drop", c.old_drop, c.new_drop)),
    ts.messages ? h("div", { class: "note", text: `Tested on ${fmt.int(ts.messages)} messages (${ts.sample || "sample"}): ${fmt.int(ts.to_siem)} to the SIEM, ${fmt.int(ts.kept_out)} kept out (${fmt.pct(ts.share_kept_out)} of the bytes), ${fmt.int(ts.rescued)} rescued by keep always.` }) : null,
    c.decided ? h("div", { class: "note", text: `${status[1]} by ${c.decider} · ${fmt.time(c.decided)}${c.decision_note ? " · “" + c.decision_note + "”" : ""}${c.result ? " · " + c.result : ""}` }) : null);
  if (c.status === "pending" && RANK[me.role] >= RANK.approver) {
    const note = h("input", { type: "text", placeholder: "Note (optional)" });
    const err = h("div", { class: "error", hidden: true });
    const own = c.author === me.name;
    const approve = h("button", { class: "good", text: "Approve and apply", disabled: own,
      title: own ? "You proposed this change; someone else must approve it" : null });
    const reject = h("button", { class: "danger", text: "Reject" });
    const act = async (what, btn) => {
      btn.disabled = true; err.hidden = true;
      try { await api(`/api/changes/${c.id}/${what}`, { note: note.value }); changes(); }
      catch (x) { err.textContent = x.message; err.hidden = false; btn.disabled = false; }
    };
    approve.addEventListener("click", () => act("approve", approve));
    reject.addEventListener("click", () => act("reject", reject));
    note.style.maxWidth = "320px";
    card.append(h("div", { class: "row" }, note, approve, reject,
      own ? h("span", { class: "note", text: "You proposed this change, so another approver must approve it." }) : null), err);
  }
  return card;
}

function diffRow(name, a, b) {
  const same = a.trim() === b.trim();
  return [h("span", { class: "h", text: name }),
    h("pre", { class: same ? "same" : "old", text: a.trim() }),
    h("pre", { class: same ? "same" : "new", text: same ? "unchanged" : b.trim() })];
}

function updateBadge(list) {
  const n = list.filter(c => c.status === "pending").length;
  const b = document.getElementById("pending-badge");
  b.textContent = n; b.hidden = !n;
}

/* ------------------------------------------------------------------ audit */
async function audit() {
  const a = await api("/api/audit");
  const chain = a.chain.ok
    ? h("span", { class: "pill good", text: `Intact · ${fmt.int(a.chain.checked)} entries verified` })
    : h("span", { class: "pill bad", text: `Tampered · chain broken at entry #${a.chain.broken_at}` });
  main().replaceChildren(
    h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "Audit log" }),
      h("div", { class: "muted", text: "Every sign-in, rule proposal and decision. Each entry carries a hash of the one before it, so editing or deleting an entry is detected." })),
      h("div", { class: "chain" }, chain)),
    h("div", { class: "panel" }, h("table", {},
      h("thead", {}, h("tr", {}, ["Time", "User", "Action", "Details", "Hash"].map(t => h("th", { text: t })))),
      h("tbody", {}, a.entries.map(e => h("tr", {},
        h("td", { text: fmt.time(e.ts) }), h("td", { text: e.user }), h("td", { text: e.action }),
        h("td", { class: "mono", text: describe(e) }), h("td", { class: "mono", text: e.hash.slice(0, 12) })))))));
}
function describe(e) {
  const d = e.details;
  if (e.action === "change.propose") return `#${d.change}: ${d.comment}`;
  if (e.action.startsWith("change.")) return `#${d.change}${d.note ? " · " + d.note : ""}${d.result ? " · " + d.result : ""}`;
  return Object.entries(d).map(([k, v]) => `${k}=${v}`).join(" ");
}

/* ------------------------------------------------------------------ health */
async function health() {
  const body = h("div", { class: "panel" }, h("div", { class: "muted", text: "Running the self-check… (up to half a minute when the SIEM does not answer)" }));
  const again = h("button", { class: "primary", text: "Run again" });
  again.onclick = () => health();
  const head = h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "Health" }),
    h("div", { class: "muted", text: "The same self-check as the seqfilter-gate doctor command: settings, rules, ports, certificates, SIEM connection, archive disk, gateway counters and the console itself." })),
    h("div", { class: "actions" }, again,
      RANK[me.role] >= RANK.admin ? h("a", { class: "button", href: "/api/health/bundle", text: "Download diagnostics bundle" }) : null));
  main().replaceChildren(head, body);
  again.disabled = true;
  const r = await api("/api/health");
  again.disabled = false;
  const verdict = r.problems
    ? h("span", { class: "pill bad", text: `${r.problems} problem${r.problems > 1 ? "s" : ""}, ${r.warnings} warning${r.warnings === 1 ? "" : "s"}` })
    : r.warnings ? h("span", { class: "pill warn", text: `No problems, ${r.warnings} warning${r.warnings > 1 ? "s" : ""}` })
    : h("span", { class: "pill good", text: "Everything looks fine" });
  const order = { FAIL: 0, WARN: 1, INFO: 2, OK: 3 };
  const rows = [...r.results].sort((a, b) => order[a.level] - order[b.level]);
  const cls = { FAIL: "bad", WARN: "warn", OK: "good", INFO: "neutral" };
  const label = { FAIL: "Problem", WARN: "Warning", OK: "OK", INFO: "Info" };
  body.replaceChildren(
    h("div", { class: "health-head" }, verdict, h("span", { class: "muted", text: `checked ${fmt.time(r.ts)}` })),
    h("table", {}, h("thead", {}, h("tr", {}, ["", "Code", "Area", "Finding and what to do"].map(t => h("th", { text: t })))),
      h("tbody", {}, rows.map(x => h("tr", {},
        h("td", {}, h("span", { class: `pill ${cls[x.level]}`, text: label[x.level] })),
        h("td", { class: "mono", text: x.code && x.level !== "OK" ? x.code : "" }),
        h("td", { text: x.area }),
        h("td", {}, h("div", { text: x.message }), x.fix && x.level !== "OK" ? h("div", { class: "fix", text: "→ " + x.fix }) : null,
          x.repair && x.level !== "OK" ? repairBox(x.repair) : null))))),
    h("p", { class: "muted", text: "Each code has its own section in the troubleshooting manual (docs/troubleshooting.md)." }));
}

function repairBox(r) {
  const box = h("div", { class: "repair" });
  if (RANK[me.role] < RANK.admin) {
    box.append(h("span", { class: "muted", text: "An admin can repair this from here." }));
    return box;
  }
  const btn = h("button", { text: "Repair…" });
  btn.onclick = () => {
    const ok = h("button", { class: "primary", text: "Yes, repair" });
    const no = h("button", { text: "Cancel" });
    const msg = h("span", {});
    no.onclick = () => box.replaceChildren(btn);
    ok.onclick = async () => {
      ok.disabled = no.disabled = true;
      msg.textContent = "Repairing…";
      try {
        const res = await api("/api/health/repair", { key: r.key });
        box.replaceChildren(h("span", { class: "pill good", text: "Repaired" }), h("span", { class: "muted", text: " " + res.message }));
        setTimeout(() => health().catch(() => {}), 2500);
      } catch (e) {
        if (e.message === "signed out") return;
        box.replaceChildren(h("span", { class: "pill bad", text: "Not repaired" }), h("span", { class: "muted", text: " " + e.message }), btn);
      }
    };
    box.replaceChildren(h("div", { class: "muted", text: "This will " + r.plan + ". It is recorded in the audit log." }), h("div", { class: "actions" }, ok, no, msg));
  };
  box.append(btn);
  return box;
}

/* ------------------------------------------------------------------ archive */
function localInput(t) {
  const d = new Date(t * 1000), z = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}T${z(d.getHours())}:${z(d.getMinutes())}`;
}

async function archive() {
  if (RANK[me.role] < RANK.approver) {
    main().replaceChildren(h("div", { class: "page-head" }, h("h1", { text: "Archive" })),
      h("div", { class: "panel muted", text: "Searching the archive shows original messages, with personal data. It needs the approver role." }));
    return;
  }
  const now = Date.now() / 1000;
  const from = h("input", { type: "datetime-local", id: "a-from", value: localInput(now - 3600) });
  const to = h("input", { type: "datetime-local", id: "a-to", value: localInput(now) });
  const cond = h("input", { type: "text", id: "a-cond", spellcheck: "false", placeholder: "Condition, e.g. srcip = '203.0.113.5' (empty: every message)" });
  const reason = h("input", { type: "text", id: "a-reason", placeholder: "Reason, e.g. incident or ticket number (required)" });
  const go = h("button", { class: "primary", text: "Search" });
  const err = h("div", { class: "error", hidden: true });
  const list = h("div", {});
  go.onclick = async () => {
    err.hidden = true;
    const start = new Date(from.value).getTime() / 1000, end = new Date(to.value).getTime() / 1000;
    try {
      await api("/api/archive/search", { start, end, condition: cond.value, reason: reason.value });
      await refresh();
    } catch (x) { err.textContent = x.message; err.hidden = false; }
  };
  async function refresh() {
    const jobs = await api("/api/archive/jobs");
    list.replaceChildren(...(jobs.length ? jobs.map(j => jobCard(j, reason, refresh, err)) :
      [h("div", { class: "panel muted", text: "No searches yet in this console session." })]));
    if (jobs.some(j => j.state === "running") && location.hash === "#archive") {
      clearInterval(timer); timer = setTimeout(() => refresh().catch(() => {}), 1500);
    }
  }
  main().replaceChildren(
    h("div", { class: "page-head" }, h("div", {}, h("h1", { text: "Archive" }),
      h("div", { class: "muted", text: "Find messages in the hourly archive, download them, or send them to the SIEM again (for example after a SIEM outage). Every search, download and re-send is recorded in the audit log." }))),
    h("div", { class: "panel" },
      h("div", { class: "row" }, h("label", { class: "field", for: "a-from", text: "From " }), from,
        h("label", { class: "field", for: "a-to", text: " to " }), to,
        h("span", { class: "muted", text: "· whole hours are searched" })),
      h("div", { class: "row" }, cond),
      h("div", { class: "row" }, reason, h("span", { class: "spacer" }), go),
      err),
    list);
  cond.style.width = "100%"; reason.style.flex = "1";
  await refresh();
}

function jobCard(j, reason, refresh, err) {
  const p = j.progress;
  const state = j.state === "running" ? h("span", { class: "pill neutral", text: j.kind === "search" ? `Searching ${p.files_done}/${p.files} files…` : "Sending…" })
    : j.state === "done" ? h("span", { class: "pill good", text: "Done" }) : h("span", { class: "pill bad", text: "Failed" });
  const kids = [h("div", { class: "row" }, h("b", { text: `#${j.id} ${j.kind === "search" ? "Search" : "Re-send of search #" + j.params.search}` }), state,
    h("span", { class: "muted", text: ` by ${j.user}, ${fmt.time(j.created)}` }))];
  if (j.kind === "search") {
    kids.push(h("div", { class: "muted", text: `${fmt.time(j.params.start)} – ${fmt.time(j.params.end)} · ${j.params.condition || "every message"} · ${j.params.other ? "both gateways · " : ""}${fmt.int(p.matches)} found in ${fmt.bytes(p.scanned_bytes)}` }));
    if (j.state === "done" && p.matches) {
      const dl = h("a", { class: "button", href: `/api/archive/jobs/${j.id}/download`, text: "Download (.log.gz)" });
      const rs = h("button", { text: `Send ${fmt.int(p.matches)} messages to the SIEM again…` });
      rs.onclick = () => {
        const ok = h("button", { class: "primary", text: "Yes, send" });
        const no = h("button", { text: "Cancel" });
        no.onclick = () => refresh();
        ok.onclick = async () => {
          ok.disabled = no.disabled = true; err.hidden = true;
          try { await api("/api/archive/resend", { search: j.id, reason: reason.value }); await refresh(); }
          catch (x) { err.textContent = x.message; err.hidden = false; ok.disabled = no.disabled = false; }
        };
        rs.replaceWith(h("div", { class: "note" },
          `The ${fmt.int(p.matches)} messages go to every destination of the filtered stream, with removing and masking applied. The SIEM may then hold some of them twice. Uses the reason above.`,
          h("div", { class: "actions" }, ok, no)));
      };
      kids.push(h("div", { class: "actions" }, dl, rs));
    }
    const cut = j.result.cut_off || [];
    if (cut.length) kids.push(h("div", { class: "note", text: `${cut.length === 1 ? "One archive file is" : cut.length + " archive files are"} incomplete, usually because a server lost power: ${cut.slice(0, 5).join(", ")}${cut.length > 5 ? " …" : ""}. Everything readable was searched.` }));
    if (j.examples.length) {
      const det = h("details", {}, h("summary", { text: `First ${j.examples.length} messages` }), ...j.examples.map(l => h("pre", { text: l })));
      kids.push(det);
    }
  } else {
    kids.push(h("div", { class: "muted", text: `${fmt.int(j.params.matches)} messages to ${j.params.destinations.join(", ")}` }));
    for (const d of (j.result.destinations || []))
      kids.push(h("div", { class: "dest", text: `${d.url}: ${fmt.int(d.msgs)} sent, ${fmt.int(d.lost)} lost, ${fmt.int(d.rejected)} rejected` }));
  }
  if (j.error) kids.push(h("div", { class: "error", text: j.error }));
  return h("div", { class: "panel" }, ...kids);
}

/* ------------------------------------------------------------------ shell */
const pages = { overview, rules, changes, audit, health, account, archive };
async function route() {
  clearInterval(timer);
  const tab = (location.hash || "#overview").slice(1);
  const page = pages[tab] ? tab : "overview";
  for (const a of document.querySelectorAll("#nav a")) a.classList.toggle("on", a.dataset.tab === page);
  try { await pages[page](); } catch (x) { if (x.message !== "signed out") main().replaceChildren(h("div", { class: "error", text: x.message })); }
  if (page === "overview") timer = setInterval(() => { if (!document.hidden) overview().catch(() => {}); }, 5000);
}
/* pages of installed extensions (seqfilter/ext.py): each script sets pages[id] */
let extensionPages = null;
function loadExtensionPages() {
  extensionPages ||= api("/api/pages").then(list => Promise.all(list.map(p => new Promise(done => {
    document.querySelector('#nav a[data-tab="audit"]').before(h("a", { href: "#" + p.id, "data-tab": p.id, text: p.label }));
    const missing = () => { throw new Error(`The page ${p.label} could not be loaded.`); };
    const el = h("script", { src: `/ext/${p.id}.js` });
    el.onload = el.onerror = () => { pages[p.id] ||= missing; done(); };
    document.head.append(el);
  })))).catch(() => { extensionPages = null; });
  return extensionPages;
}
async function start() {
  document.getElementById("top").hidden = false;
  document.getElementById("who-name").textContent = me.name;
  document.getElementById("who-role").textContent = me.role;
  api("/api/changes").then(updateBadge).catch(() => {});
  await loadExtensionPages();
  if (me) route();
}
window.addEventListener("hashchange", () => { if (me) route(); });
document.addEventListener("DOMContentLoaded", async () => {
  document.getElementById("logout").addEventListener("click", async () => {
    await api("/api/logout", {}).catch(() => {}); me = null; showLogin();
  });
  const r = await api("/api/me");
  signIn = r.sign_in || signIn;
  me = r.user;
  if (!me) return showLogin();
  if (me.stage === "totp") return showCode();
  if (me.stage === "setup") return showSetup(true);
  start();
});
