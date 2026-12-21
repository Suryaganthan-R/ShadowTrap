"use strict";
// Every piece of attacker-supplied text is inserted with textContent (via h()), never as HTML.

const $ = id => document.getElementById(id);
const SEV = ["info", "low", "medium", "high", "critical"];
const PROTOCOLS = ["ssh", "telnet", "http", "ftp", "redis"];
const state = { route: "overview", page: 0, filters: {}, me: null, ws: null, map: null, timer: null, seq: 0 };

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k === "style") el.style.cssText = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) el.append(c.nodeType ? c : String(c));
  return el;
}
function svg(tag, attrs, ...children) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...children);
  return el;
}

async function api(path, options) {
  const res = await fetch(path, options);
  if (res.status === 401 && path !== "/api/login") { showLogin(); throw new Error("Sign in required"); }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(typeof body.detail === "string" ? body.detail : `Request failed (${res.status})`);
  }
  return res.json();
}
const send = (method, path, body) =>
  api(path, { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });
const query = params => new URLSearchParams(Object.entries(params).filter(([, v]) => v !== "" && v !== undefined)).toString();
const hours = () => $("range").value;

const when = ts => ts ? new Date(ts * 1000).toLocaleString() : "";
const num = n => Number(n || 0).toLocaleString();
const bytes = n => n > 1e9 ? (n / 1e9).toFixed(1) + " GB" : n > 1e6 ? (n / 1e6).toFixed(1) + " MB" : n > 1e3 ? (n / 1e3).toFixed(1) + " KB" : n + " B";
const sev = level => h("span", { class: "sev sev" + level }, SEV[level]);
const pill = (text, cls) => h("span", { class: "pill " + (cls || "") }, text);
const card = (title, ...body) => h("div", { class: "card" }, title ? h("h3", null, title) : null, ...body);
const empty = text => h("div", { class: "empty" }, text);
const link = (text, fn) => h("a", { tabindex: 0, onclick: e => { e.stopPropagation(); fn(); }, onkeydown: e => e.key === "Enter" && fn() }, text);
const ipLink = ip => link(ip, () => showAttacker(ip));

function table(columns, rows, onRow, emptyText) {
  if (!rows.length) return empty(emptyText || "Nothing recorded in this time range.");
  return h("div", { class: "tablewrap" }, h("table", null,
    h("thead", null, h("tr", null, columns.map(c => h("th", null, c[0])))),
    h("tbody", null, rows.map(row => h("tr", onRow ? {
      class: "click", tabindex: 0, onclick: () => onRow(row), onkeydown: e => e.key === "Enter" && onRow(row)
    } : null, columns.map(c => h("td", { class: c[2] }, c[1](row))))))));
}

function pager(total, size) {
  const pages = Math.max(1, Math.ceil(total / size));
  return h("div", { class: "pager muted" }, `${num(total)} results · page ${state.page + 1} of ${pages}`,
    h("button", { disabled: state.page === 0, onclick: () => { state.page--; render(); } }, "Previous"),
    h("button", { disabled: state.page + 1 >= pages, onclick: () => { state.page++; render(); } }, "Next"));
}

// ---- charts ----
function timeline(data) {
  if (!data.timeline.length) return empty("No activity yet. Events appear here as soon as something connects to a sensor.");
  const W = 900, H = 180, step = data.bucket;
  const first = Math.floor(data.start / step) * step, count = Math.floor((data.end - first) / step) + 1;
  const columns = Array.from({ length: count }, () => ({}));
  for (const r of data.timeline) {
    const i = Math.round((r.t - first) / step);
    if (columns[i]) columns[i][r.protocol] = r.n;
  }
  const max = Math.max(1, ...columns.map(c => Object.values(c).reduce((a, b) => a + b, 0)));
  const chart = svg("svg", { class: "chart", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": "Events over time" });
  const width = W / count;
  columns.forEach((c, i) => {
    let y = H - 16;
    for (const p of PROTOCOLS) {
      if (!c[p]) continue;
      const height = c[p] / max * (H - 30);
      y -= height;
      chart.append(svg("rect", { x: i * width + 1, y, width: Math.max(1, width - 2), height, fill: `var(--${p})` },
        svg("title", {}, `${when(first + i * step)} · ${p.toUpperCase()}: ${c[p]}`)));
    }
  });
  const label = (x, text, anchor) => chart.append(svg("text", { x, y: H - 3, "text-anchor": anchor }, text));
  label(0, when(first), "start");
  label(W, "now", "end");
  chart.append(svg("text", { x: 0, y: 10 }, `peak ${num(max)}`));
  return h("div", null, chart, h("div", { class: "legend muted" },
    PROTOCOLS.map(p => h("span", null, h("i", { style: `background:var(--${p})` }), p.toUpperCase()))));
}

function bars(rows) {
  if (!rows.length) return empty("No data");
  const max = Math.max(...rows.map(r => r.n));
  return rows.map(r => h("div", { class: "bar", title: r.name || "" },
    h("span", { class: "mono" }, r.name || "(empty)"), h("b", null, num(r.n)), h("i", { style: `width:${r.n / max * 100}%` })));
}

function worldMap(locations) {
  const box = h("div", { id: "map" });
  if (!window.L) return empty("The map library could not be loaded.");
  setTimeout(() => {
    if (!box.isConnected) return;
    state.map = L.map(box, { center: [25, 10], zoom: 2, minZoom: 1, worldCopyJump: true });
    // Tile servers such as OpenStreetMap require a referrer, so send the origin only.
    L.tileLayer(state.me.tiles, { attribution: "© OpenStreetMap contributors", referrerPolicy: "origin" }).addTo(state.map);
    for (const l of locations) {
      L.circleMarker([l.lat, l.lon], { radius: 4 + Math.min(8, l.score / 12), color: "#c4262e", weight: 1, fillOpacity: .5 })
        .addTo(state.map).bindPopup(h("div", null, ipLink(l.ip), h("br"), `${l.city || ""} ${l.country || ""} · score ${l.score}`));
    }
  });
  return box;
}

// ---- detail panel ----
function openPanel(title, ...body) {
  const panel = $("panel");
  panel.replaceChildren(h("button", { style: "float:right", onclick: closePanel }, "Close"), h("h2", null, title),
    ...body.flat().filter(Boolean));
  panel.hidden = false;
  panel.scrollTop = 0;
}
const closePanel = () => { $("panel").hidden = true; };
const facts = pairs => h("dl", null, pairs.filter(p => p[1] !== null && p[1] !== undefined && p[1] !== "")
  .flatMap(([k, v]) => [h("dt", null, k), h("dd", null, v)]));

function eventDetail(e) {
  const data = typeof e.data === "string" ? JSON.parse(e.data) : e.data;
  openPanel("Event", facts([["Time", when(e.ts)], ["Source", ipLink(e.src_ip)], ["Protocol", e.protocol.toUpperCase()],
    ["Type", e.type], ["Severity", sev(e.severity)], ["Techniques", e.techniques],
    ["Session", link("Open session", () => showSession(e.session_id))]]),
    h("h3", null, "Raw data"), h("pre", { class: "mono" }, JSON.stringify(data, null, 2)));
}

async function showSession(id) {
  const { session: s, events } = await api("/api/sessions/" + encodeURIComponent(id));
  openPanel(`${s.protocol.toUpperCase()} session from ${s.src_ip}`,
    facts([["Source", ipLink(s.src_ip)], ["Started", when(s.started)],
      ["Duration", s.ended ? (s.ended - s.started).toFixed(1) + " s" : "still open"], ["Client", s.client],
      ["Username", s.username], ["Password", s.password], ["Commands", s.commands], ["Severity", sev(s.severity)],
      ["Fingerprint", s.fingerprint]]),
    h("h3", null, "Transcript"),
    events.map(e => {
      const d = JSON.parse(e.data);
      return h("div", { class: "step" }, h("div", { class: "muted" }, `+${(e.ts - s.started).toFixed(1)}s · ${e.type} `, e.severity ? sev(e.severity) : null),
        h("div", { class: "mono" }, e.type === "command" ? "$ " + d.command : e.summary),
        e.type === "auth" ? h("div", { class: "mono muted" }, "password: " + d.password) : null,
        e.type === "http.request" && d.body ? h("pre", { class: "mono" }, d.body) : null);
    }));
}

async function showAttacker(ip) {
  const { attacker: a, sessions, alerts, credentials } = await api("/api/attackers/" + encodeURIComponent(ip));
  openPanel(a.ip,
    facts([["Threat score", `${a.score} / 100`], ["Location", [a.city, a.country].filter(Boolean).join(", ") || "Unknown"],
      ["Organisation", a.org], ["ASN", a.asn], ["First seen", when(a.first_seen)], ["Last seen", when(a.last_seen)], ["Events", num(a.events)]]),
    h("div", { class: "actions" }, h("button", { onclick: () => { closePanel(); go("hunting", { ip: a.ip }); } }, "Hunt all events")),
    h("h3", null, "Incidents"), table([["Severity", r => sev(r.severity)], ["Title", r => r.title], ["Hits", r => r.hits]], alerts, showAlert, "No incidents"),
    h("h3", null, "Sessions"), table([["Started", r => when(r.started)], ["Protocol", r => r.protocol], ["Commands", r => r.commands], ["Severity", r => sev(r.severity)]], sessions, r => showSession(r.id), "No sessions"),
    h("h3", null, "Credentials tried"), table([["Username", r => r.username, "mono"], ["Password", r => r.password, "mono"], ["Times", r => r.n]], credentials, null, "None"));
}

function showAlert(a) {
  const note = h("textarea", { placeholder: "Investigation notes", maxlength: 2000 });
  note.value = a.note || "";
  const admin = state.me.role === "admin";
  const set = status => async () => {
    await send("PATCH", "/api/alerts/" + a.id, { status, note: note.value });
    closePanel();
    render();
  };
  openPanel(a.title,
    facts([["Severity", sev(a.severity)], ["Status", a.status], ["Source", ipLink(a.src_ip)], ["First seen", when(a.ts)],
      ["Last seen", when(a.updated)], ["Occurrences", a.hits], ["Technique", a.techniques],
      ["Session", link("Open session", () => showSession(a.session_id))]]),
    h("h3", null, "Evidence"), h("pre", { class: "mono" }, a.evidence),
    admin ? [note, h("div", { class: "actions" },
      h("button", { onclick: set("investigating") }, "Mark investigating"),
      h("button", { class: "primary", onclick: set("closed") }, "Close incident"),
      h("button", { onclick: set("new") }, "Reopen"))] : h("p", { class: "muted" }, a.note));
}

// ---- filters ----
function search(placeholder) {
  const input = h("input", { type: "search", placeholder, "aria-label": placeholder, value: state.filters.q || "" });
  input.addEventListener("keydown", e => { if (e.key === "Enter") { state.filters.q = input.value; state.page = 0; render(); } });
  return input;
}
function choice(key, label, options) {
  const select = h("select", { "aria-label": label }, options.map(([v, text]) => h("option", { value: v }, text)));
  select.value = state.filters[key] ?? "";
  select.addEventListener("change", () => { state.filters[key] = select.value; state.page = 0; render(); });
  return select;
}
const protocolChoice = () => choice("protocol", "Protocol", [["", "All protocols"], ...PROTOCOLS.map(p => [p, p.toUpperCase()])]);
const severityChoice = () => choice("severity", "Minimum severity", [["", "Any severity"], ["1", "Low +"], ["2", "Medium +"], ["3", "High +"], ["4", "Critical"]]);

// ---- pages ----
const PAGES = {
  overview: {
    group: "General", title: "Overview", live: true,
    async view() {
      const d = await api("/api/overview?" + query({ hours: hours() }));
      const t = d.totals;
      const tile = (label, value, route) => h("div", { class: "tile" + (route ? " link" : ""), onclick: route && (() => go(route)) },
        h("span", { class: "muted" }, label), h("b", null, num(value)));
      return [
        h("div", { class: "tiles" }, tile("Open incidents", t.open_alerts, "incidents"), tile("Events", t.events, "hunting"),
          tile("Sessions", t.sessions, "sessions"), tile("Attackers", t.attackers, "attackers"),
          tile("Login attempts", t.logins), tile("Commands", t.commands), tile("Files captured", t.artifacts, "artifacts")),
        card("Events over time", timeline(d)),
        card("Attack origins", worldMap(d.locations), d.locations.length ? null :
          h("p", { class: "muted" }, "Only public source addresses with a successful GeoIP lookup are plotted.")),
        h("div", { class: "grid" },
          card("Incidents by severity", bars([...d.severity].sort((a, b) => b.severity - a.severity).map(r => ({ name: SEV[r.severity], n: r.n })))),
          card("Sessions by protocol", bars(d.protocols)), card("Top countries", bars(d.countries)),
          card("Top usernames", bars(d.usernames)), card("Top passwords", bars(d.passwords)),
          card("Top commands", bars(d.commands)), card("Top web requests", bars(d.paths))),
      ];
    },
  },
  incidents: {
    group: "Threat management", title: "Incidents", live: true,
    filters: () => [search("Search incidents"), choice("status", "Status", [["", "All statuses"], ["open", "Open"], ["new", "New"], ["investigating", "Investigating"], ["closed", "Closed"]]), severityChoice()],
    async view() {
      const d = await api("/api/alerts?" + query({ hours: hours(), ...state.filters, limit: 50, offset: state.page * 50 }));
      return card(null, table([["Severity", r => sev(r.severity)], ["Incident", r => r.title], ["Source", r => ipLink(r.src_ip)],
        ["Evidence", r => r.evidence, "clip mono"], ["Hits", r => r.hits], ["Status", r => pill(r.status)], ["Last seen", r => when(r.updated)]],
        d.items, showAlert, "No incidents match."), pager(d.total, 50));
    },
  },
  live: {
    group: "Threat management", title: "Live monitor",
    async view() {
      const d = await api("/api/events?" + query({ hours: 1, limit: 100 }));
      const body = h("tbody", { id: "stream" }, d.items.map(streamRow));
      const pause = h("input", { type: "checkbox", id: "pause" });
      return card("Newest events first", h("label", null, pause, " Pause stream"),
        h("div", { class: "tablewrap" }, h("table", null,
          h("thead", null, h("tr", null, ["Time", "Protocol", "Source", "Event", "Severity"].map(x => h("th", null, x)))), body)),
        d.items.length ? null : h("p", { class: "muted", id: "waiting" }, "Waiting for connections."));
    },
  },
  hunting: {
    group: "Threat management", title: "Hunting",
    filters: () => [search("Search commands, payloads, IPs, T-codes"), protocolChoice(), severityChoice(),
      choice("type", "Event type", [["", "All events"], ...["auth", "command", "http.request", "redis.command", "ftp.command", "file", "ssh.forward", "ssh.publickey", "session.open"].map(x => [x, x])]),
      state.filters.ip ? h("button", { onclick: () => { delete state.filters.ip; render(); } }, `IP ${state.filters.ip} ✕`) : null],
    async view() {
      const d = await api("/api/events?" + query({ hours: hours(), ...state.filters, limit: 100, offset: state.page * 100 }));
      return card(null, table([["Time", r => when(r.ts)], ["Protocol", r => r.protocol], ["Source", r => ipLink(r.src_ip)],
        ["Type", r => r.type], ["Event", r => r.summary, "clip mono"], ["Severity", r => sev(r.severity)]], d.items, eventDetail), pager(d.total, 100));
    },
  },
  sessions: {
    group: "Investigation", title: "Sessions",
    filters: () => [search("IP, username, client, fingerprint"), protocolChoice()],
    async view() {
      const d = await api("/api/sessions?" + query({ hours: hours(), ...state.filters, limit: 100, offset: state.page * 100 }));
      return card(null, table([["Started", r => when(r.started)], ["Protocol", r => r.protocol], ["Source", r => ipLink(r.src_ip)],
        ["Username", r => r.username, "mono"], ["Client", r => r.client, "clip"], ["Commands", r => r.commands],
        ["Severity", r => sev(r.severity)]], d.items, r => showSession(r.id)), pager(d.total, 100));
    },
  },
  attackers: {
    group: "Investigation", title: "Attackers",
    filters: () => [search("IP, country, organisation")],
    async view() {
      const d = await api("/api/attackers?" + query({ hours: hours(), ...state.filters, limit: 100, offset: state.page * 100 }));
      return card(null, table([["Score", r => r.score], ["IP", r => ipLink(r.ip)], ["Country", r => r.country || "Unknown"],
        ["Organisation", r => r.org, "clip"], ["Events", r => num(r.events)], ["First seen", r => when(r.first_seen)],
        ["Last seen", r => when(r.last_seen)]], d.items, r => showAttacker(r.ip)), pager(d.total, 100));
    },
  },
  campaigns: {
    group: "Investigation", title: "Campaigns",
    async view() {
      const rows = await api("/api/campaigns?" + query({ hours: hours() }));
      return card("Sessions that ran an identical command sequence", table([["Fingerprint", r => r.fingerprint, "mono"],
        ["First command", r => r.sample, "clip mono"], ["Sources", r => r.sources], ["Sessions", r => r.sessions],
        ["Severity", r => sev(r.severity)], ["Last seen", r => when(r.last_seen)]], rows,
        r => go("sessions", { q: r.fingerprint }), "No repeated attack scripts seen yet."));
    },
  },
  mitre: {
    group: "Intelligence", title: "MITRE ATT&CK",
    async view() {
      const rows = await api("/api/mitre?" + query({ hours: hours() }));
      const tactics = [...new Set(rows.map(r => r.tactic))];
      return card("Techniques observed (click to see the events)", h("div", { class: "matrix" }, tactics.map(tactic =>
        h("div", null, h("h4", null, tactic), rows.filter(r => r.tactic === tactic).map(r =>
          h("div", { class: "tech" + (r.count ? " hot" : ""), onclick: () => go("hunting", { q: r.id }) },
            h("b", null, r.count ? num(r.count) : ""), h("div", { class: "muted" }, r.id), r.name))))));
    },
  },
  artifacts: {
    group: "Intelligence", title: "Captured files",
    async view() {
      const rows = await api("/api/artifacts");
      return card("Files are stored unexecuted. Treat downloads as live malware.", table([
        ["SHA-256", r => h("span", { class: "mono" }, r.sha256.slice(0, 20) + "…")], ["Name", r => r.name, "clip mono"],
        ["Method", r => r.source], ["Size", r => bytes(r.size)], ["Source", r => ipLink(r.src_ip)], ["Seen", r => r.hits],
        ["Last seen", r => when(r.last_seen)]], rows, r => openPanel("Captured file",
          facts([["SHA-256", r.sha256], ["Name", r.name], ["Size", bytes(r.size)], ["Method", r.source], ["URL", r.url],
            ["First source", ipLink(r.src_ip)], ["First seen", when(r.first_seen)], ["Session", link("Open session", () => showSession(r.session_id))]]),
          state.me.role === "admin" ? h("div", { class: "actions" }, h("a", { href: `/api/artifacts/${r.sha256}/download` }, "Download sample")) : null),
        "No files captured yet."));
    },
  },
  intel: {
    group: "Intelligence", title: "Threat intelligence",
    async view() {
      const rows = await api("/api/iocs");
      const exports = [["blocklist", "Firewall blocklist"], ["csv", "CSV"], ["json", "JSON"], ["stix", "STIX 2.1"]];
      return [card("Export indicators", h("p", { class: "muted" }, "Attacker addresses with a threat score of 10 or more, plus URLs, IPs and file hashes they used."),
        h("div", { class: "actions" }, exports.map(([k, text]) => h("a", { href: "/api/export/" + k }, h("button", null, text))))),
        card("Indicators referenced by attackers", table([["Type", r => r.kind], ["Value", r => r.value, "clip mono"],
          ["Hits", r => r.hits], ["First source", r => ipLink(r.src_ip)], ["Last seen", r => when(r.last_seen)]], rows, null, "No indicators yet."))];
    },
  },
  system: {
    group: "Configuration", title: "Sensors and settings", live: true,
    async view() {
      const s = await api("/api/system");
      const result = h("span", { class: "muted" });
      const test = async () => {
        result.textContent = "Sending…";
        const r = await send("POST", "/api/system/test-notification");
        result.textContent = Object.entries(r).map(([k, v]) => `${k}: ${v}`).join(", ") || "No channel is configured.";
      };
      return [
        card("Sensors", table([["Sensor", r => r[0]], ["Internal port", r => r[1].port || ""],
          ["Status", r => pill(r[1].status, r[1].status === "listening" ? "ok" : r[1].status === "disabled" ? "" : "bad")]], Object.entries(s.sensors))),
        h("div", { class: "grid" },
          card("Health", facts([["Node", s.node], ["Version", s.version], ["Uptime", (s.uptime / 3600).toFixed(1) + " h"],
            ["Open connections", s.connections], ["Events queued", s.queue], ["Events dropped", s.dropped],
            ["Database", bytes(s.database_bytes)], ["Disk free", `${bytes(s.disk_free)} of ${bytes(s.disk_total)}`]])),
          card("Configuration", facts(Object.entries(s.config).map(([k, v]) => [k, String(v)])), h("p", { class: "muted" }, "Set through environment variables; restart to apply.")),
          card("Notifications", facts(Object.entries(s.notifications).map(([k, v]) => [k, v ? "configured" : "not configured"])),
            state.me.role === "admin" ? h("div", { class: "actions" }, h("button", { onclick: test }, "Send test"), result) : null)),
      ];
    },
  },
  audit: {
    group: "Configuration", title: "Audit log", adminOnly: true,
    async view() {
      const rows = await api("/api/audit");
      return card(null, table([["Time", r => when(r.ts)], ["User", r => r.user], ["From", r => r.ip], ["Action", r => r.action]], rows));
    },
  },
};

function streamRow(e) {
  return h("tr", { class: "click", onclick: () => eventDetail(e) }, h("td", null, new Date(e.ts * 1000).toLocaleTimeString()),
    h("td", null, e.protocol), h("td", null, ipLink(e.src_ip)), h("td", { class: "clip mono" }, e.summary), h("td", null, sev(e.severity)));
}

function buildNav() {
  const nav = $("nav");
  nav.replaceChildren();
  let group = "";
  for (const [key, p] of Object.entries(PAGES)) {
    if (p.adminOnly && state.me.role !== "admin") continue;
    if (p.group !== group) nav.append(h("h4", null, group = p.group));
    nav.append(h("a", { class: key === state.route ? "active" : "", href: "#" + key }, p.title));
  }
}

function go(route, filters) {
  state.pending = filters || {};
  if (location.hash === "#" + route) navigate();
  else location.hash = route;
}

function navigate() {
  const route = location.hash.slice(1);
  state.route = PAGES[route] ? route : "overview";
  state.filters = state.pending || {};
  state.pending = null;
  state.page = 0;
  closePanel();
  $("app").classList.remove("open");
  buildNav();
  render();
}

async function render(quiet) {
  const page = PAGES[state.route], seq = ++state.seq;
  $("title").textContent = page.title;
  if (!quiet) $("filters").replaceChildren(...(page.filters ? page.filters().filter(Boolean) : []));
  try {
    const content = await page.view();
    if (seq !== state.seq) return;
    if (state.map) { state.map.remove(); state.map = null; }
    $("view").replaceChildren(...[content].flat());
  } catch (error) {
    if (seq === state.seq) $("view").replaceChildren(card("Could not load this page", h("p", null, error.message)));
  }
}

// ---- live connection ----
function connect() {
  if (state.ws) return;
  const ws = state.ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/ws`);
  const status = (text, cls) => { $("live").textContent = text; $("live").className = "pill " + cls; };
  ws.onopen = () => status("● Live", "ok");
  ws.onclose = event => {
    status("Disconnected", "bad");
    state.ws = null;
    if (event.code !== 1008) setTimeout(() => state.me && connect(), 3000);
    else api("/api/me").catch(() => {});
  };
  ws.onmessage = message => {
    const m = JSON.parse(message.data);
    if (m.kind === "alert" && m.alert.severity >= 3) toast(m.alert);
    if (m.kind !== "event") return;
    if (state.route === "live") {
      const body = $("stream");
      if (body && !$("pause").checked) {
        body.prepend(streamRow(m.event));
        $("waiting")?.remove();
        while (body.children.length > 200) body.lastChild.remove();
      }
    } else if (PAGES[state.route].live && !state.timer && $("panel").hidden) {
      // Coalesce bursts into one refresh so a flood does not hammer the API.
      state.timer = setTimeout(() => { state.timer = null; if (state.me) render(true); }, 5000);
    }
  };
}

function toast(alert) {
  const box = h("div", { class: "toast", onclick: () => { box.remove(); go("incidents"); } },
    h("b", null, alert.title), h("div", { class: "muted" }, `${alert.src_ip} · ${SEV[alert.severity]}`));
  $("toasts").append(box);
  while ($("toasts").children.length > 4) $("toasts").firstChild.remove();
  setTimeout(() => box.remove(), 8000);
}

// ---- session ----
function showLogin() {
  state.me = null;
  if (state.ws) state.ws.close();
  closePanel();
  $("app").hidden = true;
  $("login").hidden = false;
}

async function boot() {
  state.me = await api("/api/me");
  $("login").hidden = true;
  $("app").hidden = false;
  $("who").textContent = `${state.me.user} (${state.me.role})`;
  $("node").textContent = state.me.node;
  connect();
  navigate();
}

$("login-form").addEventListener("submit", async event => {
  event.preventDefault();
  const form = event.target;
  $("login-error").textContent = "";
  try {
    await send("POST", "/api/login", { username: form.username.value, password: form.password.value });
    form.reset();
    await boot();
  } catch (error) {
    $("login-error").textContent = error.message;
  }
});
$("logout").addEventListener("click", async () => { await send("POST", "/api/logout").catch(() => {}); showLogin(); });
$("refresh").addEventListener("click", () => render());
$("range").addEventListener("change", () => { state.page = 0; render(); });
$("menu").addEventListener("click", () => $("app").classList.toggle(matchMedia("(max-width: 800px)").matches ? "open" : "collapsed"));
$("theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("theme", next);
  if (state.route === "overview") render(true);
});
addEventListener("hashchange", () => state.me && navigate());
addEventListener("keydown", e => e.key === "Escape" && closePanel());

document.documentElement.dataset.theme =
  localStorage.getItem("theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light");
boot().catch(showLogin);
