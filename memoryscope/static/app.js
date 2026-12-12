"use strict";
// Toutes les données issues d'une image mémoire sont non fiables :
// elles sont insérées uniquement comme texte (jamais via innerHTML).
const $ = id => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";
const SEV = ["critique", "élevée", "moyenne", "faible"];
const COLORS = { critique: "#ff4d6a", "élevée": "#ff8a3d", moyenne: "#f5c451", faible: "#4cc3ff" };
const DECISIONS = { a_examiner: "À examiner", confirme: "Confirmé", faux_positif: "Faux positif" };
const sizeText = n => n >= 1073741824 ? (n / 1073741824).toFixed(2) + " Go" : n >= 1048576 ? (n / 1048576).toFixed(1) + " Mo" : Math.max(1, Math.round(n / 1024)) + " Ko";
const state = { analyses: [], id: null, ctx: null, volatility: null, timer: null, render: 0 };

function h(tag, attrs, ...children) {
  const node = tag.startsWith("svg:") ? document.createElementNS(SVG, tag.slice(4)) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === null || v === undefined || v === false) continue;
    if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat(Infinity)) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : String(c));
  }
  return node;
}

async function api(url, options = {}) {
  const init = { method: options.method || "GET", headers: { "X-MemoryScope": "1" } };
  if (options.json) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(options.json); }
  if (options.form) init.body = options.form;
  const response = await fetch(url, init);
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `Erreur ${response.status}`);
  return data;
}

function toast(message, error) {
  const t = $("toast");
  t.textContent = message; t.className = error ? "err" : ""; t.style.display = "block";
  clearTimeout(t.timer); t.timer = setTimeout(() => (t.style.display = "none"), 6000);
}

async function run(button, task) {
  if (button) button.disabled = true;
  try { await task(); } catch (e) { toast(e.message, true); } finally { if (button) button.disabled = false; }
}

const badge = (severity, text) => h("span", { class: `badge s-${severity}` }, text || severity);
const scoreBadge = s => badge(s >= 70 ? "critique" : s >= 40 ? "élevée" : s >= 15 ? "moyenne" : "ok", s);
const card = (title, ...body) => h("div", { class: "card" }, title && h("h3", {}, title), body);

// ------------------------------------------------------------ tableaux
function table(columns, rows, { search = true, onRow, extra } = {}) {
  let filter = "", sort = null, direction = 1;
  const body = h("tbody"), count = h("span", { class: "muted" });
  const value = (r, c) => c.value(r);
  function draw() {
    let list = rows.filter(r => (!extra || extra.test(r)) &&
      (!filter || columns.some(c => String(value(r, c) ?? "").toLowerCase().includes(filter))));
    if (sort) list = [...list].sort((a, b) => {
      const x = value(a, sort) ?? "", y = value(b, sort) ?? "";
      return direction * (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y)));
    });
    const shown = list.slice(0, 600);
    body.replaceChildren(...shown.map(r => h("tr", onRow ? {
      class: "click", tabindex: 0, onclick: () => onRow(r), onkeydown: e => e.key === "Enter" && onRow(r) } : {},
      columns.map(c => h("td", { class: c.mono && "mono" }, c.render ? c.render(r) : value(r, c))))));
    if (!list.length) body.append(h("tr", {}, h("td", { colspan: columns.length, class: "muted" }, "Aucun élément.")));
    count.textContent = list.length > shown.length ? `${shown.length} affichés sur ${list.length} (affinez la recherche)` : `${list.length} élément(s)`;
  }
  const head = h("thead", {}, h("tr", {}, columns.map(c => h("th", { onclick: () => {
    direction = sort === c ? -direction : 1; sort = c; draw(); } }, c.label, " ↕"))));
  if (extra) extra.control.addEventListener("change", draw);
  draw();
  return h("div", {},
    search && h("div", { class: "toolbar" }, h("input", { type: "search", placeholder: "Rechercher…", "aria-label": "Rechercher",
      oninput: e => { filter = e.target.value.toLowerCase(); draw(); } }), extra && extra.control, count),
    h("div", { class: "table-wrap" }, h("table", {}, head, body)));
}
const col = (label, key, more) => Object.assign({ label, value: typeof key === "function" ? key : r => r[key] }, more);

// ------------------------------------------------------------ graphiques (SVG)
function bars(items, color = "#2f7bff") {
  if (!items.length) return h("p", { class: "muted" }, "Aucune donnée.");
  const max = Math.max(...items.map(i => i.value), 1), row = 28, w = 520;
  return h("svg:svg", { viewBox: `0 0 ${w} ${items.length * row}`, width: "100%", role: "img" }, items.map((i, n) => [
    h("svg:text", { x: 0, y: n * row + 17 }, i.label.length > 28 ? i.label.slice(0, 27) + "…" : i.label),
    h("svg:rect", { x: 180, y: n * row + 6, width: 300, height: 14, rx: 4, fill: "#07102a" }),
    h("svg:rect", { x: 180, y: n * row + 6, width: Math.max(3, 300 * i.value / max), height: 14, rx: 4, fill: i.color || color },
      h("svg:title", {}, `${i.label} : ${i.value}`)),
    h("svg:text", { x: 490, y: n * row + 17 }, i.value)]));
}

function donut(items, center) {
  const total = items.reduce((s, i) => s + i.value, 0), R = 62, C = 2 * Math.PI * R;
  let offset = 0;
  return h("svg:svg", { viewBox: "0 0 340 170", width: "100%", role: "img" },
    h("svg:circle", { cx: 85, cy: 85, r: R, fill: "none", stroke: "#07102a", "stroke-width": 22 }),
    items.filter(i => i.value).map(i => {
      const length = C * i.value / total;
      const part = h("svg:circle", { cx: 85, cy: 85, r: R, fill: "none", stroke: i.color, "stroke-width": 22,
        "stroke-dasharray": `${length} ${C - length}`, "stroke-dashoffset": -offset, transform: "rotate(-90 85 85)" },
        h("svg:title", {}, `${i.label} : ${i.value}`));
      offset += length; return part;
    }),
    h("svg:text", { x: 85, y: 93, "text-anchor": "middle", style: "font-size:26px;font-weight:700;fill:#e6eeff" }, center),
    items.map((i, n) => [h("svg:rect", { x: 190, y: 42 + n * 24, width: 11, height: 11, rx: 3, fill: i.color }),
      h("svg:text", { x: 208, y: 52 + n * 24 }, `${i.label} : ${i.value}`)]));
}

function histogram(events) {
  const times = events.map(e => Date.parse(e.time.replace(" ", "T") + "Z")).filter(Number.isFinite);
  if (!times.length) return h("p", { class: "muted" }, "Aucun événement daté.");
  const min = Math.min(...times), max = Math.max(...times), n = 40, buckets = Array(n).fill(0);
  times.forEach(t => buckets[max > min ? Math.min(n - 1, Math.floor((t - min) / (max - min) * n)) : 0]++);
  const top = Math.max(...buckets), fmt = t => new Date(t).toISOString().slice(0, 19).replace("T", " ");
  return h("svg:svg", { viewBox: "0 0 600 150", width: "100%", role: "img" },
    h("svg:line", { x1: 0, y1: 126, x2: 600, y2: 126, stroke: "#1d3363" }),
    buckets.map((v, i) => v ? h("svg:rect", { x: i * 15 + 2, y: 126 - 110 * v / top, width: 11, height: 110 * v / top, rx: 3, fill: "#2f7bff" },
      h("svg:title", {}, `${fmt(min + (max - min) * i / n)} : ${v} événement(s)`)) : null),
    h("svg:text", { x: 0, y: 144 }, fmt(min)), h("svg:text", { x: 600, y: 144, "text-anchor": "end" }, fmt(max)),
    h("svg:text", { x: 0, y: 11 }, `max ${top}`));
}

function networkGraph(connections) {
  const links = new Map();
  connections.filter(c => c.external).forEach(c => links.set(`${c.pid}|${c.faddr}`, c));
  const list = [...links.values()].slice(0, 40);
  if (!list.length) return h("p", { class: "muted" }, "Aucune connexion externe.");
  const procs = [...new Set(list.map(c => `${c.owner || "?"} (${c.pid})`))], ips = [...new Set(list.map(c => c.faddr))];
  const height = Math.max(procs.length, ips.length) * 42 + 20;
  const y = (i, n) => (i + 0.5) * height / n;
  const flagged = new Set(state.ctx.results.findings.filter(f => f.pid !== null).map(f => f.pid));
  return h("svg:svg", { viewBox: `0 0 700 ${height}`, width: "100%", role: "img" },
    list.map(c => {
      const a = y(procs.indexOf(`${c.owner || "?"} (${c.pid})`), procs.length), b = y(ips.indexOf(c.faddr), ips.length);
      return h("svg:path", { d: `M200 ${a} C350 ${a},350 ${b},500 ${b}`, fill: "none",
        stroke: flagged.has(c.pid) ? "#ff4d6a" : "#2f7bff", "stroke-width": 1.6, opacity: .8 },
        h("svg:title", {}, `${c.owner} → ${c.faddr}:${c.fport}`));
    }),
    procs.map((p, i) => {
      const bad = flagged.has(Number(p.match(/\((-?\d+)\)$/)[1]));
      return [h("svg:circle", { cx: 200, cy: y(i, procs.length), r: 7, fill: bad ? "#ff4d6a" : "#2f7bff" }),
        h("svg:text", { x: 186, y: y(i, procs.length) + 4, "text-anchor": "end" }, p)];
    }),
    ips.map((ip, i) => [h("svg:rect", { x: 494, y: y(i, ips.length) - 6, width: 12, height: 12, rx: 3, fill: "#4cc3ff" }),
      h("svg:text", { x: 516, y: y(i, ips.length) + 4 }, ip)]));
}

// ------------------------------------------------------------ dialogue processus
function openDialog(...content) {
  const d = $("dialog");
  d.replaceChildren(...content.flat().filter(Boolean),
    h("div", { class: "actions" }, h("button", { onclick: () => d.close() }, "Fermer")));
  if (!d.open) d.showModal();
  d.scrollTop = 0;
}

// Explorateur de fichiers de l'ordinateur local : l'enquêteur choisit n'importe quelle image mémoire.
function browseDialog(onPick) {
  const box = h("div");
  let showAll = false;
  async function go(path) {
    let d;
    try { d = await api(`/api/fs?path=${encodeURIComponent(path || "")}&all=${showAll ? 1 : 0}`); }
    catch (e) { toast(e.message, true); return; }
    box.replaceChildren(...[
      h("h2", {}, "Choisir une image mémoire"),
      h("p", { class: "mono muted" }, d.path || "Ce PC (lecteurs)"),
      h("div", { class: "toolbar" },
        d.parent !== null && h("button", { onclick: () => go(d.parent) }, "⬆ Dossier parent"),
        d.shortcuts.map(s => h("button", { onclick: () => go(s.path) }, s.name))),
      h("div", { class: "toolbar" }, h("label", { style: "margin:0;display:flex;gap:8px;align-items:center;color:var(--text)" },
        h("input", { type: "checkbox", checked: showAll, style: "width:auto;margin:0",
          onchange: e => { showAll = e.target.checked; go(d.path); } }), " Afficher tous les types de fichiers")),
      h("div", { class: "table-wrap", style: "max-height:44vh" }, h("table", {}, h("tbody", {},
        d.entries.length ? d.entries.map(e => h("tr", { class: "click", tabindex: 0,
          onclick: () => e.dir ? go(e.path) : pick(e), onkeydown: ev => ev.key === "Enter" && (e.dir ? go(e.path) : pick(e)) },
          h("td", {}, (e.dir ? "📁 " : "📄 ") + e.name), h("td", { class: "muted" }, e.dir ? "" : sizeText(e.size))))
        : h("tr", {}, h("td", { class: "muted" }, "Aucun fichier de ce type ici. Ouvrez un dossier ou cochez « tous les types »."))))),
      d.truncated && h("p", { class: "muted" }, "Liste tronquée à 1500 éléments.")].filter(Boolean));
  }
  function pick(e) {
    if (!e.recognized && !confirm(`« ${e.name} » n'a pas une extension d'image mémoire connue. L'utiliser quand même ?`)) return;
    $("dialog").close(); onPick(e.path, !e.recognized);
  }
  openDialog(box);
  go("");
}

function showProcess(pid) {
  const r = state.ctx.results, p = r.processes.find(x => x.pid === pid);
  if (!p) return toast(`PID ${pid} absent de la liste des processus.`, true);
  const chain = [], seen = new Set();
  for (let c = p; c && !seen.has(c.pid); c = r.processes.find(x => x.pid === c.ppid)) { seen.add(c.pid); chain.unshift(c); }
  const findings = r.findings.filter(f => f.pid === pid), network = r.connections.filter(c => c.pid === pid);
  const children = r.processes.filter(x => x.ppid === pid && x.pid !== pid);
  const link = x => h("button", { onclick: () => showProcess(x.pid) }, `${x.name} (${x.pid})`);
  openDialog(
    h("h2", {}, `${p.name} · PID ${p.pid} `, scoreBadge(p.score), p.hidden && [" ", badge("critique", "caché")]),
    h("h3", {}, "Chaîne de lancement"), h("div", { class: "actions" }, chain.map((x, i) => [i ? "→" : null, link(x)])),
    children.length ? [h("h3", {}, "Processus enfants"), h("div", { class: "actions" }, children.map(link))] : null,
    h("h3", {}, "Ligne de commande"), h("pre", {}, p.cmdline || "Non disponible"),
    h("p", { class: "muted" }, `Chemin : ${p.path || "non disponible"} · Créé : ${p.create || "—"} · Terminé : ${p.exit || "—"} · Threads : ${p.threads} · Handles : ${p.handles}`),
    p.anomaly !== null && h("p", {}, `Score d'atypie (modèle) : ${p.anomaly}/100`,
      p.anomaly_reasons.length ? ` — ${p.anomaly_reasons.join(", ")}` : ""),
    h("h3", {}, `Alertes (${findings.length})`), findings.length ? findings.map(f => findingCard(f)) : h("p", { class: "muted" }, "Aucune alerte."),
    h("h3", {}, `Connexions réseau (${network.length})`),
    network.map(c => h("div", { class: "mono" }, `${c.proto} ${c.laddr}:${c.lport} → ${c.faddr}:${c.fport} ${c.state}`)));
}

function findingCard(f) {
  const decision = state.ctx.triage[f.id] || {};
  const select = h("select", { "aria-label": "Décision" }, Object.entries(DECISIONS).map(([v, t]) =>
    h("option", { value: v, selected: v === (decision.status || "a_examiner") }, t)));
  const note = h("input", { type: "text", placeholder: "Note de l'enquêteur", value: decision.note || "", "aria-label": "Note", style: "flex:1" });
  const save = h("button", { onclick: () => run(save, async () => {
    await api(`/api/analyses/${state.id}/triage`, { method: "POST", json: { finding_id: f.id, status: select.value, note: note.value } });
    state.ctx.triage[f.id] = { status: select.value, note: note.value };
    toast("Décision enregistrée.");
  }) }, "Enregistrer");
  return h("div", { class: `card finding s-${f.severity}` },
    h("div", { class: "head" }, badge(f.severity), h("b", {}, f.title), h("span", { class: "muted" }, `${f.mitre} · ${f.tactic}`),
      f.pid !== null && h("button", { onclick: () => showProcess(f.pid) }, `${f.process} (${f.pid})`)),
    h("pre", {}, f.evidence), f.advice && h("p", { class: "muted" }, "À vérifier : " + f.advice),
    h("div", { class: "toolbar" }, select, note, save));
}

// ------------------------------------------------------------ pages
const PAGES = {
  dashboard(r) {
    const count = s => r.findings.filter(f => f.severity === s).length;
    const tactics = {};
    r.findings.forEach(f => (tactics[f.tactic] = (tactics[f.tactic] || 0) + 1));
    const kpi = (label, v, cls) => h("div", { class: `card kpi ${cls || ""}` }, h("b", {}, v), h("span", {}, label));
    const risky = r.processes.filter(p => p.score).sort((a, b) => b.score - a.score).slice(0, 8);
    const odd = r.processes.filter(p => p.anomaly !== null).sort((a, b) => b.anomaly - a.anomaly).slice(0, 8);
    return [
      h("div", { class: "grid kpis" }, kpi(`Risque estimé : ${r.risk.level}`, `${r.risk.score}/100`, r.risk.score >= 70 ? "crit" : r.risk.score >= 40 ? "high" : ""),
        kpi("Processus", r.processes.length), kpi("Processus cachés", r.processes.filter(p => p.hidden).length),
        kpi("Connexions externes", r.connections.filter(c => c.external).length),
        kpi("Alertes", r.findings.length), kpi("Alertes critiques", count("critique"), count("critique") ? "crit" : "")),
      h("div", { class: "grid" }, card("Synthèse automatique", r.summary.map(s => h("p", {}, s)))),
      h("div", { class: "grid two" },
        card("Alertes par sévérité", donut(SEV.map(s => ({ label: s, value: count(s), color: COLORS[s] })), r.findings.length)),
        card("Alertes par tactique MITRE ATT&CK", bars(Object.entries(tactics).sort((a, b) => b[1] - a[1]).map(([label, value]) => ({ label, value })))),
        card("Processus les plus à risque (score des règles)", bars(risky.map(p => ({ label: `${p.name} (${p.pid})`, value: p.score,
          color: COLORS[p.score >= 70 ? "critique" : p.score >= 40 ? "élevée" : "moyenne"] })))),
        card("Processus atypiques (Isolation Forest)", bars(odd.map(p => ({ label: `${p.name} (${p.pid})`, value: p.anomaly })), "#4cc3ff"),
          h("p", { class: "muted" }, r.model_status, " Atypique ne signifie pas malveillant."))),
      card("Activité dans le temps (UTC)", histogram(r.timeline))];
  },
  alerts(r) {
    const select = h("select", { "aria-label": "Sévérité" }, h("option", { value: "" }, "Toutes les sévérités"), SEV.map(s => h("option", { value: s }, s)));
    const list = h("div");
    const draw = () => {
      const items = r.findings.filter(f => !select.value || f.severity === select.value);
      list.replaceChildren(...(items.length ? items.map(findingCard) : [h("p", { class: "muted" }, "Aucune alerte.")]));
    };
    select.addEventListener("change", draw); draw();
    return [h("div", { class: "toolbar" }, select), list];
  },
  processes(r) {
    const only = h("select", { "aria-label": "Filtre" }, h("option", { value: "" }, "Tous les processus"), h("option", { value: "1" }, "Suspects seulement"));
    return table([col("PID", "pid"), col("PPID", "ppid"), col("Nom", "name"),
      col("Score", "score", { render: p => [scoreBadge(p.score), p.hidden && [" ", badge("critique", "caché")]] }),
      col("Atypie", p => p.anomaly ?? "—"), col("Threads", "threads"), col("Créé (UTC)", "create"),
      col("Ligne de commande", p => p.cmdline.length > 110 ? p.cmdline.slice(0, 110) + "…" : p.cmdline, { mono: true })],
      r.processes, { onRow: p => showProcess(p.pid), extra: { control: only, test: p => !only.value || p.score > 0 } });
  },
  tree(r) {
    const ids = new Set(r.processes.map(p => p.pid)), seen = new Set();
    const node = p => {
      seen.add(p.pid);
      const kids = r.processes.filter(c => c.ppid === p.pid && !seen.has(c.pid));
      return h("li", {}, h("button", { class: p.score >= 70 ? "s-critique" : p.score >= 40 ? "s-élevée" : p.score ? "s-moyenne" : "",
        onclick: () => showProcess(p.pid) }, `${p.name} (${p.pid})${p.score ? " ● " + p.score : ""}${p.hidden ? " [caché]" : ""}`),
        kids.length ? h("ul", {}, kids.map(node)) : null);
    };
    const roots = r.processes.filter(p => !ids.has(p.ppid) || p.ppid === p.pid).map(node);
    r.processes.forEach(p => { if (!seen.has(p.pid)) roots.push(node(p)); });
    return card("Arbre des processus (cliquez pour le détail)", h("div", { class: "tree" }, h("ul", {}, roots)));
  },
  network(r) {
    return [h("div", { class: "grid" }, card("Graphe d'association : processus → adresses externes (rouge : processus en alerte)", networkGraph(r.connections))),
      table([col("Proto", "proto"), col("Adresse locale", c => `${c.laddr}:${c.lport}`, { mono: true }),
        col("Adresse distante", c => `${c.faddr}:${c.fport}`, { mono: true }),
        col("Portée", c => c.external ? "Externe" : "Interne / écoute", { render: c => c.external ? badge("élevée", "Externe") : "Interne / écoute" }),
        col("État", "state"), col("PID", "pid"), col("Processus", "owner"), col("Créée (UTC)", "created")],
        r.connections, { onRow: c => showProcess(c.pid) })];
  },
  malfind(r) {
    return [h("p", { class: "muted" }, "Régions signalées par malfind. Cliquez pour voir le contenu. Les moteurs JIT peuvent produire des faux positifs."),
      table([col("PID", "pid"), col("Processus", "process"), col("Début", "start", { mono: true }), col("Fin", "end", { mono: true }),
        col("Protection", "protection"), col("Premiers octets", m => m.hexdump.slice(0, 47), { mono: true })], r.malfind, {
        onRow: m => openDialog(h("h2", {}, `${m.process} (${m.pid}) · ${m.start}`), h("h3", {}, "Hexdump"), h("pre", {}, m.hexdump || "—"),
          h("h3", {}, "Désassemblage"), h("pre", {}, m.disasm || "—")) })];
  },
  persistence(r) {
    return [h("h3", {}, "Clés Run du registre"), table([col("Clé", "key", { mono: true }), col("Nom", "name"), col("Valeur", "data", { mono: true }),
      col("Dernière écriture", "last_write")], r.runkeys), h("h3", {}, "Services Windows"),
      table([col("Nom", "name"), col("Libellé", "display"), col("État", "state"), col("Démarrage", "start"), col("PID", s => s.pid > 0 ? s.pid : "—"),
        col("Binaire", "binary", { mono: true })], r.services)];
  },
  dlls(r) {
    return [r.dlls_total > r.dlls.length && h("p", { class: "muted" }, `${r.dlls.length} DLL conservées sur ${r.dlls_total}.`),
      table([col("PID", "pid"), col("Processus", "process"), col("Module", "name"), col("Chemin", "path", { mono: true }),
        col("Chargée (UTC)", "load")], r.dlls, { onRow: d => showProcess(d.pid) })];
  },
  timeline(r) {
    return [h("div", { class: "grid" }, card("Densité des événements", histogram(r.timeline))),
      table([col("Date (UTC)", "time"), col("Type", "type"), col("Détail", "text"),
        col("Alerte", e => r.findings.some(f => f.pid !== null && f.pid === e.pid) ? "oui" : "", {
          render: e => r.findings.some(f => f.pid !== null && f.pid === e.pid) ? badge("élevée", "processus en alerte") : "" })],
        r.timeline, { onRow: e => e.pid !== null && showProcess(e.pid) })];
  },
  iocs(r) {
    return [h("p", { class: "muted" }, "Indicateurs observés, à qualifier avant tout blocage : une adresse externe n'est pas forcément malveillante."),
      h("div", { class: "toolbar" }, h("a", { class: "btn primary", href: `/api/analyses/${state.id}/report.csv` }, "Exporter en CSV")),
      table([col("Type", "type"), col("Valeur", "value", { mono: true }), col("Source", i => i.sources.join(", ")), col("PID", i => i.pids.join(", "))], r.iocs)];
  },
  reports(r) {
    const make = (fmt, title, text) => card(title, h("p", { class: "muted" }, text),
      h("a", { class: "btn primary", href: `/api/analyses/${state.id}/report.${fmt}` }, `Télécharger ${fmt.toUpperCase()}`));
    return [h("div", { class: "grid kpis" }, make("pdf", "Rapport PDF", "Rapport complet : preuve, empreintes, synthèse, alertes et décisions."),
      make("html", "Rapport HTML", "Version consultable dans un navigateur."), make("json", "Données JSON", "Tous les résultats pour un traitement externe."),
      make("csv", "IOC (CSV)", "Indicateurs pour un tableur ou un SIEM.")),
      Object.keys(r.errors).length ? card("Limites de cette analyse", Object.entries(r.errors).map(([k, v]) => h("pre", {}, `${k} : ${v}`))) : null,
      card("Informations système", Object.entries(r.info).map(([k, v]) => h("div", { class: "mono" }, `${k} : ${v}`)))];
  },
};

async function casesPage() {
  const cases = await api("/api/cases");
  const field = (label, name, required) => h("label", {}, label, h("input", { name, required }));
  const form = h("form", { onsubmit: e => { e.preventDefault(); run(null, async () => {
    const { id } = await api("/api/cases", { method: "POST", json: Object.fromEntries(new FormData(form)) });
    location.hash = `case/${id}`; }); } },
    field("Nom de l'affaire *", "name", true), field("Enquêteur", "investigator"), field("Description", "description"),
    h("button", { class: "primary" }, "Créer l'affaire"));
  return [h("div", { class: "grid two" }, card("Nouvelle affaire", form),
    card("Démonstration", h("p", { class: "muted" }, "Charge un scénario d'attaque entièrement fictif pour découvrir toutes les fonctions sans image mémoire."), demoButton())),
    table([col("N°", "id"), col("Affaire", "name"), col("Enquêteur", "investigator"), col("Preuves", "evidence_count"), col("Créée", "created")],
      cases, { onRow: c => (location.hash = `case/${c.id}`) })];
}

function demoButton() {
  const b = h("button", { class: "primary", onclick: () => run(b, async () => {
    const { analysis_id } = await api("/api/demo", { method: "POST" });
    await selectAnalysis(analysis_id); location.hash = "dashboard"; }) }, "Lancer la démonstration");
  return b;
}

async function casePage(id) {
  const c = await api(`/api/cases/${id}`);
  const blocks = [h("div", { class: "grid" }, card(c.name, h("p", { class: "muted" }, `Enquêteur : ${c.investigator || "—"} · Créée : ${c.created}`), h("p", {}, c.description)))];
  if (!c.is_demo) {
    const file = h("input", { type: "file", accept: ".raw,.mem,.dmp,.vmem,.bin,.img,.lime", "aria-label": "Image mémoire" });
    const path = h("input", { type: "text", placeholder: "C:\\Evidence\\memoire.raw", style: "width:100%", "aria-label": "Chemin de l'image" });
    const json = h("input", { type: "file", multiple: true, accept: ".json", "aria-label": "Fichiers JSON" });
    let anyExt = false;
    const add = h("button", { class: "primary", onclick: () => run(add, async () => {
      let options;
      if (file.files[0]) { const form = new FormData(); form.append("file", file.files[0]); options = { method: "POST", form }; }
      else if (path.value.trim()) options = { method: "POST", json: { path: path.value, any_extension: anyExt } };
      else throw new Error("Choisissez un fichier ou indiquez son chemin.");
      toast("Ajout et calcul des empreintes en cours…");
      await api(`/api/cases/${id}/evidence`, options); toast("Preuve ajoutée."); render(); }) }, "Ajouter la preuve");
    const imp = h("button", { class: "primary", onclick: () => run(imp, async () => {
      const form = new FormData(); [...json.files].forEach(f => form.append("files", f));
      const { analysis_id } = await api(`/api/cases/${id}/import`, { method: "POST", form });
      await selectAnalysis(analysis_id); location.hash = "dashboard"; }) }, "Importer et analyser");
    const drop = h("div", { class: "drop", ondragover: e => { e.preventDefault(); drop.classList.add("over"); },
      ondragleave: () => drop.classList.remove("over"),
      ondrop: e => { e.preventDefault(); drop.classList.remove("over"); file.files = e.dataTransfer.files; } },
      h("p", {}, "Glissez l'image mémoire ici ou choisissez-la"), file);
    blocks.push(h("div", { class: "grid two" },
      card("Image mémoire",
        h("p", {}, h("button", { class: "primary", onclick: () => browseDialog((p, any) => { path.value = p; anyExt = any; add.click(); }) },
          "📂 Parcourir mon ordinateur…")),
        h("p", { class: "muted" }, "Naviguez dans vos dossiers et cliquez sur l'image : aucune copie du fichier n'est faite. Ou bien :"),
        drop, h("p", { class: "muted" }, "Ou indiquez le chemin complet à la main :"), path, h("p", {}, add)),
      card("Importer des résultats Volatility (JSON)", h("p", { class: "muted" }, "pslist.json (ou psscan.json) obligatoire ; cmdline, netscan, malfind, dlllist, svcscan, printkey, info facultatifs."), json, h("p", {}, imp))));
  }
  let running = false;
  blocks.push(h("h3", {}, "Preuves"));
  for (const e of c.evidence) {
    const analyse = h("button", { class: "primary", onclick: () => run(analyse, async () => {
      await api(`/api/evidence/${e.id}/analyze`, { method: "POST" }); render(); }) }, "Analyser la mémoire");
    const verify = h("button", { onclick: () => run(verify, async () => {
      const v = await api(`/api/evidence/${e.id}/verify`, { method: "POST" });
      toast(v.intact ? "Intégrité conforme : SHA-256 identique." : "ATTENTION : le fichier a été modifié.", !v.intact); }) }, "Vérifier l'intégrité");
    blocks.push(h("div", { class: "grid" }, card(e.filename,
      h("div", { class: "mono muted" }, `SHA-256 : ${e.sha256 || "— (données fictives)"}`), e.md5 && h("div", { class: "mono muted" }, `MD5 : ${e.md5}`),
      h("div", { class: "muted" }, `Ajoutée : ${e.added}${e.size ? " · " + (e.size / 1048576).toFixed(2) + " Mo" : ""}`),
      e.kind === "dump" && h("p", { class: "actions" }, analyse, verify),
      e.analyses.map(a => {
        running = running || a.status === "running";
        return h("div", { class: "toolbar" }, h("b", {}, `Analyse #${a.id}`),
          a.status === "running" ? [h("div", { class: "progress" }, h("i", { style: `width:${a.progress}%` })), h("span", { class: "muted" }, `${a.progress}% · ${a.step}`)]
          : a.status === "done" ? [badge("ok", "terminée"), h("button", { onclick: () => run(null, async () => { await selectAnalysis(a.id); location.hash = "dashboard"; }) }, "Ouvrir les résultats")]
          : [badge("critique", "échec"), h("pre", { style: "flex-basis:100%" }, a.error || "")]);
      }))));
  }
  if (!c.evidence.length) blocks.push(h("p", { class: "muted" }, "Aucune preuve pour le moment."));
  if (running) state.timer = setTimeout(() => render(), 2500);
  return blocks;
}

async function auditPage() {
  const a = await api("/api/audit");
  return [h("p", {}, a.integrity.valid ? badge("ok", "Chaîne du journal vérifiée") : badge("critique", `Journal altéré à l'entrée ${a.integrity.broken_at}`)),
    table([col("N°", "id"), col("Date", "ts"), col("Affaire", "case_id"), col("Action", "action"), col("Détail", "details"),
      col("Empreinte", e => e.hash.slice(0, 16), { mono: true })], a.entries)];
}

// ------------------------------------------------------------ navigation
const MENU = [["Enquête", [["cases", "Affaires & preuves"], ["audit", "Journal de traçabilité"]]],
  ["Analyse", [["dashboard", "Tableau de bord"], ["alerts", "Alertes"], ["processes", "Processus"], ["tree", "Arbre des processus"],
    ["network", "Réseau"], ["malfind", "Injection mémoire"], ["persistence", "Persistance"], ["dlls", "DLL"], ["timeline", "Chronologie"],
    ["iocs", "IOC"], ["reports", "Rapports"]]]];
const TITLES = Object.fromEntries(MENU.flatMap(g => g[1]));

async function selectAnalysis(id) {
  state.ctx = await api(`/api/analyses/${id}`); state.id = id;
  try { sessionStorage.setItem("analysis", id); } catch { /* stockage indisponible */ }
}

async function render() {
  clearTimeout(state.timer);
  const token = ++state.render;
  const [page, arg] = (location.hash.slice(1) || "dashboard").split("/");
  try {
    state.analyses = await api("/api/analyses");
    const done = state.analyses.filter(a => a.status === "done");
    if (!state.ctx && done.length) {
      let saved; try { saved = Number(sessionStorage.getItem("analysis")); } catch { saved = 0; }
      await selectAnalysis(done.some(a => a.id === saved) ? saved : done[0].id);
    }
    const results = state.ctx && state.ctx.results;
    let content;
    if (page === "cases") content = await casesPage();
    else if (page === "case") content = await casePage(Number(arg));
    else if (page === "audit") content = await auditPage();
    else if (PAGES[page] && results) content = PAGES[page](results);
    else content = h("div", { class: "card empty" }, h("h2", {}, "Aucune analyse disponible"),
      h("p", {}, "Créez une affaire puis ajoutez une image mémoire, ou lancez la démonstration avec des données fictives."),
      h("div", { class: "actions", style: "justify-content:center" }, h("a", { class: "btn", href: "#cases" }, "Créer une affaire"), demoButton()));
    if (token !== state.render) return;
    const active = page === "case" ? "cases" : page;
    const badges = results ? { alerts: results.findings.length, processes: results.processes.length, iocs: results.iocs.length } : {};
    $("nav").replaceChildren(...MENU.flatMap(([group, items]) => [h("h4", {}, group),
      ...items.map(([key, label]) => h("a", { href: `#${key}`, class: key === active && "active" }, label, key in badges && h("span", {}, badges[key])))]));
    const picker = h("select", { "aria-label": "Analyse affichée", onchange: e => run(null, async () => { await selectAnalysis(Number(e.target.value)); render(); }) },
      done.map(a => h("option", { value: a.id, selected: a.id === state.id }, `#${a.id} · ${a.case_name}`)));
    $("topbar").replaceChildren(h("h1", {}, TITLES[active] || "MemoryScope AI"), h("div", { class: "actions" },
      done.length ? picker : null, h("a", { class: "btn", href: "#cases" }, "Analyser une mémoire"),
      results && h("a", { class: "btn primary", href: `/api/analyses/${state.id}/report.pdf` }, "Exporter le rapport PDF")));
    const notices = [];
    if (results && !["cases", "case", "audit"].includes(page)) {
      if (state.ctx.evidence.kind === "demo") notices.push(h("div", { class: "notice demo" }, "Mode démonstration : toutes les données affichées sont fictives."));
      const missing = Object.keys(results.errors);
      if (missing.length) notices.push(h("div", { class: "notice" }, `Analyse partielle, artefacts manquants : ${missing.join(", ")}. Voir la page Rapports.`));
    }
    $("banner").replaceChildren(...notices);
    $("view").replaceChildren(...[content].flat(Infinity).filter(Boolean));
  } catch (e) { toast(e.message, true); }
}

window.addEventListener("hashchange", () => { if ($("dialog").open) $("dialog").close(); render(); });
api("/api/status").then(s => $("engine").replaceChildren(
  h("div", {}, h("span", { class: s.volatility ? "dot" : "dot off" }), s.volatility ? `Volatility 3 ${s.volatility}` : "Volatility 3 non installé"),
  h("div", {}, `Version ${s.version} · local`))).catch(e => toast(e.message, true));
render();
