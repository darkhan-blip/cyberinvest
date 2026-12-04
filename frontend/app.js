/* Следопыт — фронтенд без сборки (vanilla JS + Cytoscape). */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n, d = 0) => (n == null || isNaN(n) ? "—" : Number(n).toLocaleString("ru-RU", { maximumFractionDigits: d, minimumFractionDigits: d }));
const short = (a) => (a && a.length > 16 ? `${a.slice(0, 6)}…${a.slice(-4)}` : a || "");
const kfmt = (n) => (n >= 1e6 ? (n / 1e6).toFixed(1) + "M" : n >= 1e3 ? (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + "k" : fmt(n, n < 1 ? 2 : 0));

// Фазы как в Mulder: Catalog → Extraction → Cross-System + TI → Alternative Narrative + Audit → Report
const PHASES = [["catalog", "Каталог и вопросы"], ["extraction", "Извлечение"], ["correlation", "Корреляция + TI"], ["narrative", "Альт. версия и аудит"], ["report", "Отчёт"]];
const ORIGIN_RU = { agent: ["ИИ-агент", "ai"], rules: ["экстрактор", "rule"], coverage_audit: ["аудит покрытия", "cov"] };
const BY_RU = { llm: "ИИ", rules: "правило", gate: "гейт", audit: "аудит" };
const SEV_RU = { critical: "крит.", high: "высокий", medium: "средний", low: "низкий", info: "инфо" };
const ST_RU = { confirmed: "подтверждена", downgraded: "понижена", rejected: "снята" };
const H_RU = { answered: "✓ подтверждена", ruled_out: "⊘ отброшена", undetermined: "? не определена", open: "… проверяется" };
// Только типографские знаки (без эмодзи): журнал читается как протокол
const EV_ICON = {
  start: "▶", phase_start: "§", phase_end: "", step: "·", tool_call: "→", tool_result: "✓", tool_error: "×", finding: "■",
  critique: "±", hypothesis: "?", hypothesis_resolved: "◆", gate: "▣", llm: "∴", provenance_rejected: "⊘", error: "×", done: "■",
  agent_start: "ИИ", agent_thought: "…", agent_action: "›", agent_end: "ИИ", chat_question: "В", chat_answer: "О",
  llm_call: "⇄",
};
const DIFF_LEVEL = { "базовый": 1, "средний": 2, "сложный": 3 };
const MODE_RU = { forensics: "Режим 01 · Digital Forensics", crypto: "Режим 02 · Crypto & Fraud Tracing" };
const SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

const state = {
  mode: "forensics",
  health: null,
  demos: [],
  files: [],
  byMode: { forensics: null, crypto: null }, // {caseId, events, result, status, live}
  es: null,
  tab: "overview",
  logFilter: "all",
  timer: null,
  cy: null,
  sel: { forensics: null, crypto: null }, // выбранный жюри демо-кейс в каждом режиме
  opts: { forensics: { llm: true, live: false, shuffle: false }, crypto: { llm: true, live: false, shuffle: false } },
};
const cur = () => state.byMode[state.mode];

/* ------------------------------------------------------------------ init */
async function init() {
  $$(".mode").forEach((b) => b.addEventListener("click", () => setMode(b.dataset.mode)));
  $$(".lf").forEach((b) => b.addEventListener("click", () => {
    $$(".lf").forEach((x) => x.classList.toggle("active", x === b));
    state.logFilter = b.dataset.f;
    renderLog();
  }));
  setupUpload();
  $("#crypto-form").addEventListener("submit", (e) => { e.preventDefault(); runCrypto(); });
  $("#c-hops").addEventListener("input", (e) => ($("#c-hops-out").textContent = e.target.value));
  $("#btn-history").addEventListener("click", showHistory);
  $("#exp-print").addEventListener("click", printReport);
  renderPhases();
  try {
    state.health = await (await fetch("/api/health")).json();
    const chip = $("#chip-llm");
    if (state.health.llm_available) { chip.textContent = `ИИ-агент: ${state.health.model}`; chip.classList.add("ok"); }
    else { chip.textContent = "ИИ: нет ключа — только правила"; chip.classList.add("warn"); }
    $("#lim-mb").textContent = state.health.limits.max_upload_mb;
    $("#c-hops").max = state.health.limits.max_hops;
  } catch { $("#chip-llm").textContent = "сервер недоступен"; }
  state.demos = await (await fetch("/api/demos")).json();
  renderDemos();
}

function setMode(mode) {
  state.mode = mode;
  $$(".mode").forEach((b) => b.classList.toggle("active", b.dataset.mode === mode));
  $("#input-forensics").classList.toggle("hidden", mode !== "forensics");
  $("#input-crypto").classList.toggle("hidden", mode !== "crypto");
  state.tab = "overview";
  renderPhases();
  renderLog();
  renderRight();
}

/* ------------------------------------------------------------------ demos */
function renderDemos() {
  for (const mode of ["forensics", "crypto"]) {
    const list = state.demos.filter((d) => d.mode === mode)
      .sort((x, y) => (DIFF_LEVEL[x.difficulty] || 9) - (DIFF_LEVEL[y.difficulty] || 9));
    if (!list.find((d) => d.id === state.sel[mode]) && list.length) state.sel[mode] = list[0].id;
    const el = $("#demo-" + mode);
    el.innerHTML = list.map((d, i) => caseItem(d, i, d.id === state.sel[mode])).join("");
    $$(".case", el).forEach((row) => $(".case-row", row).addEventListener("click", () => {
      if (state.sel[mode] === row.dataset.id) return;
      state.sel[mode] = row.dataset.id;
      renderDemos();
    }));
    const d = list.find((x) => x.id === state.sel[mode]);
    if (!d) continue;
    const o = state.opts[mode];
    $$("[data-opt]", el).forEach((inp) => inp.addEventListener("change", () => {
      o[inp.dataset.opt] = inp.checked;
      if (inp.dataset.opt !== "llm" && inp.checked) o.llm = true;   // живой прогон и свежие данные имеют смысл только с ИИ
      if (inp.dataset.opt === "llm" && !inp.checked) o.live = false;
      $$("[data-opt]", el).forEach((x) => (x.checked = o[x.dataset.opt]));
      $(".opt-note", el).classList.toggle("on", o.live || o.shuffle);
    }));
    if (mode === "forensics") {
      $$("[data-file]", el).forEach((b) => b.addEventListener("click", () => previewFile(d.id, b.dataset.file)));
      $("#btn-demo-f").addEventListener("click", () => runForensics(d.id, o.llm, { live_llm: o.live, shuffle: o.shuffle }));
    } else {
      const go = (target) => runCrypto({ target, hops: 3, min_amount: 0, demo: d.id, live: false, use_llm: o.llm, live_llm: o.live, shuffle: o.shuffle });
      $("#btn-demo-c1").addEventListener("click", () => go(d.seed));
      $("#btn-demo-c2").addEventListener("click", () => go(d.victim_tx));
    }
  }
}

function caseItem(d, i, sel) {
  const lvl = DIFF_LEVEL[d.difficulty] || 0;
  const head = `<div class="case-row"><div class="cno">${String(i + 1).padStart(2, "0")}</div>
    <div><div class="ctitle">${esc(d.title)}</div><div class="ctag">${esc(d.tagline || "")}</div></div>
    <div class="diff" title="сложность кейса">${[1, 2, 3].map((k) => `<i class="${k <= lvl ? "on" : ""}"></i>`).join("")}<span>${esc(d.difficulty || "")}</span></div></div>`;
  if (!sel) return `<div class="case" data-id="${esc(d.id)}">${head}</div>`;
  const tags = (d.tags || []).length ? `<div class="tags">${d.tags.map((t) => `<span>${esc(t)}</span>`).join("")}</div>` : "";
  const noise = (d.noise || []).length ? `<div class="noise"><b>Ловушки для ИИ</b>${d.noise.map(esc).join(" · ")}</div>` : "";
  const toggle = (mode) => {
    const o = state.opts[mode];
    const t = (k, label, hint) => `<label class="toggle" title="${esc(hint)}"><input type="checkbox" data-opt="${k}" ${o[k] ? "checked" : ""}><span></span> ${label}</label>`;
    return `<div class="opts">${t("llm", "ИИ-агент", "Расследование ведёт ИИ-агент (Gemini); без него — только детерминированные правила")}
      ${t("live", "Живой прогон", "Ответы модели не берутся из кэша: каждый запрос уходит в Gemini API в реальном времени")}
      ${t("shuffle", "Перемешать данные", "Новый вариант кейса: другие IP / адреса / хэши / даты при том же сценарии. Таких данных модель никогда не видела")}</div>
      <div class="opt-note ${o.live || o.shuffle ? "on" : ""}">Без кэша: все запросы идут к модели в реальном времени — на бесплатном тарифе это 1–2 минуты.</div>`;
  };
  const body = d.mode === "forensics"
    ? `<div class="files-h">Материалы · ${d.files.length} файлов${d.host ? ` · узел ${esc(d.host)} (${esc(d.host_ip || "")})` : ""}</div>
       <div class="dc-files">${d.files.map((x) => `<button data-file="${esc(x.name)}" title="Открыть сырые данные">${esc(x.name)}</button>`).join("")}</div>
       ${toggle("forensics")}<button class="btn primary full" id="btn-demo-f">Начать расследование ▶</button>`
    : `<div class="files-h">${d.chain === "evm" ? "Ethereum · USDT ERC-20" : "TRON · USDT TRC-20"} · ${d.victims} потерпевших</div>
       <div class="seed"><span>кошелёк-сборщик (исходная точка)</span>${esc(d.seed)}</div>
       ${toggle("crypto")}
       <div class="row"><button class="btn primary" id="btn-demo-c1" title="${esc(d.seed)}">От кошелька ▶</button>
         <button class="btn" id="btn-demo-c2" title="${esc(d.victim_tx)}">От транзакции потерпевшего ▶</button></div>`;
  return `<div class="case sel" data-id="${esc(d.id)}">${head}<div class="case-body"><p class="cdesc">${esc(d.description)}</p>${tags}${noise}${body}</div></div>`;
}

async function previewFile(demo, name) {
  const txt = await (await fetch(`/api/demos/${demo}/files/${encodeURIComponent(name)}`)).text();
  openDialog(`<h3>${esc(name)} <span class="muted" style="font-size:12px">сырые данные (синтетика)</span></h3><pre>${esc(txt)}</pre>`);
}

/* ------------------------------------------------------------------ upload */
function setupUpload() {
  const dz = $("#dropzone"), input = $("#file-input");
  const add = (list) => {
    for (const f of list) if (!state.files.find((x) => x.name === f.name)) state.files.push(f);
    renderFiles();
  };
  input.addEventListener("change", () => add(input.files));
  ["dragenter", "dragover"].forEach((e) => dz.addEventListener(e, (ev) => { ev.preventDefault(); dz.classList.add("over"); }));
  ["dragleave", "drop"].forEach((e) => dz.addEventListener(e, (ev) => { ev.preventDefault(); dz.classList.remove("over"); }));
  dz.addEventListener("drop", (ev) => add(ev.dataTransfer.files));
  $("#btn-run-forensics").addEventListener("click", () => runForensics(null, $("#f-llm").checked));
}
function renderFiles() {
  $("#file-list").innerHTML = state.files.map((f, i) =>
    `<li><span>${esc(f.name)}</span><span>${fmt(f.size / 1024)} КБ <a href="#" data-i="${i}" class="ref">✕</a></span></li>`).join("");
  $$("#file-list [data-i]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); state.files.splice(+a.dataset.i, 1); renderFiles(); }));
  $("#btn-run-forensics").disabled = !state.files.length;
}

/* ------------------------------------------------------------------ run */
async function runForensics(demo, useLlm, extra = {}) {
  const fd = new FormData();
  if (demo) fd.append("demo", demo);
  else state.files.forEach((f) => fd.append("files", f, f.name));
  fd.append("use_llm", useLlm ? "true" : "false");
  fd.append("live_llm", extra.live_llm ? "true" : "false");
  fd.append("shuffle", extra.shuffle ? "true" : "false");
  const r = await fetch("/api/investigations/forensics", { method: "POST", body: fd });
  if (!r.ok) return alertErr(r);
  const j = await r.json();
  start(j.case_id, "forensics", { variant: j.variant, live: !!extra.live_llm && useLlm });
}

async function runCrypto(preset) {
  const body = preset || {
    target: $("#c-target").value.trim(), hops: +$("#c-hops").value, min_amount: +$("#c-min").value || 0,
    start: $("#c-start").value || null, end: $("#c-end").value || null, live: $("#c-live").checked, use_llm: $("#c-llm").checked,
  };
  const r = await fetch("/api/investigations/crypto", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  if (!r.ok) return alertErr(r);
  const j = await r.json();
  start(j.case_id, "crypto", { variant: j.variant, live: !!body.live_llm && body.use_llm });
}

async function alertErr(r) {
  let msg = r.statusText;
  try { const j = await r.json(); msg = typeof j.detail === "string" ? j.detail : JSON.stringify(j.detail); } catch {}
  openDialog(`<h3>Ошибка</h3><p>${esc(msg)}</p>`);
}

function start(caseId, mode, badges = {}) {
  if (state.es) state.es.close();
  if (state.mode !== mode) setMode(mode);
  state.byMode[mode] = { caseId, events: [], result: null, status: "running", live: { findings: {}, hyp: {} }, t0: Date.now(), badges };
  state.tab = "overview";
  renderPhases();
  renderLog();
  renderRight();
  subscribe(caseId, mode);
}

function subscribe(caseId, mode, after = 0) {
  const es = new EventSource(`/api/cases/${caseId}/events?after=${after}`);
  state.es = es;
  clearInterval(state.timer);
  state.timer = setInterval(() => {
    const c = state.byMode[mode];
    if (c && c.status === "running" && state.mode === mode) $("#run-timer").textContent = `${((Date.now() - c.t0) / 1000).toFixed(1)} с`;
  }, 100);
  es.onmessage = (m) => onEvent(mode, JSON.parse(m.data));
  es.addEventListener("end", async () => {
    es.close();
    await loadCase(caseId, mode);
  });
  es.onerror = () => { /* браузер переподключится автоматически; при завершении придёт end */ };
}

async function loadCase(caseId, mode) {
  const c = await (await fetch(`/api/cases/${caseId}`)).json();
  const slot = state.byMode[mode] || (state.byMode[mode] = { caseId, live: { findings: {}, hyp: {} } });
  slot.caseId = caseId;
  slot.result = c.result;
  slot.status = c.status;
  slot.events = c.events || slot.events || [];
  slot.title = c.title;
  clearInterval(state.timer);
  if (state.mode === mode) {
    $("#run-timer").textContent = c.result ? `${c.result.duration_s} с` : "";
    renderPhases(); renderLog(); renderRight();
  }
}

let renderPending = false;
function onEvent(mode, ev) {
  const c = state.byMode[mode];
  if (!c || c.events.find((e) => e.seq === ev.seq)) return;
  c.events.push(ev);
  const L = c.live;
  if (ev.type === "finding") L.findings[ev.data.id] = ev.data;
  if (ev.type === "critique" && L.findings[ev.data.finding_id]) {
    const f = L.findings[ev.data.finding_id];
    f.critique = [...(f.critique || []), ev.data];
    if (ev.data.verdict === "reject") f.status = "rejected";
    else if (ev.data.verdict === "downgrade" && f.status !== "rejected") f.status = "downgraded";
  }
  if (ev.type === "hypothesis" || ev.type === "hypothesis_resolved") L.hyp[ev.data.id] = ev.data;
  if (state.mode !== mode) return;
  appendLog(ev);
  updatePhase(ev);
  if (ev.type === "llm_call") renderMeter();
  if (!renderPending) {
    renderPending = true;
    setTimeout(() => { renderPending = false; if (!c.result) renderRight(); }, 250);
  }
}

/* ------------------------------------------------------------------ phases + log */
function renderPhases() {
  const c = cur();
  const evs = c ? c.events : [];
  $("#phases").innerHTML = PHASES.map(([k, t], i) => {
    const started = evs.find((e) => e.type === "phase_start" && e.data?.phase === k);
    const ended = evs.find((e) => e.type === "phase_end" && e.data?.phase === k);
    const failed = !ended && started && evs.find((e) => e.type === "error");
    const cls = failed ? "fail" : ended ? "done" : started ? "active" : "";
    return `<li class="${cls}" id="ph-${k}"><span class="pn">${i + 1}</span>${t}<span class="pt">${ended ? ended.data.duration_s + " с" : started ? "…" : ""}</span></li>`;
  }).join("");
  if (!c) $("#run-timer").textContent = "—";
}
function updatePhase(ev) {
  if (ev.type === "phase_start" || ev.type === "phase_end" || ev.type === "error") renderPhases();
}
const LOG_GROUPS = {
  tool: ["tool_call", "tool_result", "tool_error"], finding: ["finding", "provenance_rejected"],
  critique: ["critique", "hypothesis_resolved", "gate"],
  llm: ["llm", "llm_call", "agent_start", "agent_thought", "agent_action", "agent_end", "provenance_rejected", "chat_question", "chat_answer"],
};
function logVisible(ev) {
  if (ev.type === "phase_end") return false;
  if (state.logFilter === "all") return true;
  return (LOG_GROUPS[state.logFilter] || []).includes(ev.type) || ev.type === "phase_start";
}
function logLine(ev) {
  const lvl = ev.level !== "info" ? ev.level : "";
  const by = ev.type === "tool_call" && ev.data?.by === "agent" ? " by-agent" : "";
  let msg = linkify(esc(ev.message));
  if (ev.type === "agent_action" && ev.data?.args && Object.keys(ev.data.args).length) {
    msg += `<span class="args">${esc(JSON.stringify(ev.data.args)).slice(0, 220)}</span>`;
  }
  const cached = ev.data?.cached ? '<span class="cache-tag" title="ответ модели воспроизведён из кэша">кэш</span>' : "";
  return `<div class="ev ${ev.type} ${lvl}${by}"><span class="t">${ev.t != null ? ev.t.toFixed(1) : ""}</span><span class="ic">${EV_ICON[ev.type] ?? "·"}</span><span class="m">${msg}${cached}</span></div>`;
}
function llmCalls(c) {
  return (c?.events || []).filter((e) => e.type === "llm_call");
}
function callStats(calls) {
  const live = calls.filter((e) => !e.data.cached && !e.data.error);
  const sum = (k) => live.reduce((s, e) => s + (e.data[k] || 0), 0);
  return { live: live.length, cached: calls.filter((e) => e.data.cached).length, errors: calls.filter((e) => e.data.error).length,
    tin: sum("tokens_in"), tout: sum("tokens_out"), ms: live.length ? sum("ms") / live.length : 0,
    retries: calls.reduce((s, e) => s + (e.data.retries || []).length, 0), models: [...new Set(calls.map((e) => e.data.model).filter(Boolean))],
    keys: [...new Set(live.map((e) => e.data.key).filter(Boolean))] };
}
function renderMeter() {
  const el = $("#llm-meter");
  const calls = llmCalls(cur());
  el.classList.toggle("hidden", !calls.length);
  if (!calls.length) return;
  const s = callStats(calls);
  el.innerHTML = `<b>Обращения к модели</b><span><i>${s.live}</i> живых</span><span><i>${s.cached}</i> из кэша</span>
    <span><i>${fmt(s.tin)}→${fmt(s.tout)}</i> токенов</span>${s.live ? `<span>в среднем <i>${(s.ms / 1000).toFixed(1)} с</i></span>` : ""}
    ${s.retries ? `<span class="warn">отказов API: ${s.retries}</span>` : ""}${s.errors ? `<span class="warn">ошибок: ${s.errors}</span>` : ""}`;
}
function renderLog() {
  renderMeter();
  const c = cur();
  const log = $("#log");
  if (!c || !c.events.length) { log.innerHTML = `<div class="empty">Запустите демо-кейс или загрузите данные — здесь появится пошаговый журнал агента.</div>`; return; }
  log.innerHTML = c.events.filter(logVisible).map(logLine).join("");
  log.scrollTop = log.scrollHeight;
  bindRefs(log);
}
function appendLog(ev) {
  if (!logVisible(ev)) return;
  const log = $("#log");
  if (log.querySelector(".empty")) log.innerHTML = "";
  const nearBottom = log.scrollHeight - log.scrollTop - log.clientHeight < 80;
  log.insertAdjacentHTML("beforeend", logLine(ev));
  bindRefs(log.lastElementChild);
  if (nearBottom) log.scrollTop = log.scrollHeight;
}
function linkify(html) {
  return html.replace(/\b(TC-\d{3})\b/g, '<span class="ref" data-tc="$1">$1</span>')
    .replace(/\b(F-\d{2})\b/g, '<span class="ref" data-fid="$1">$1</span>');
}
function bindRefs(root) {
  if (!root) return;
  $$("[data-tc]", root).forEach((el) => el.addEventListener("click", () => showAudit(el.dataset.tc)));
  $$("[data-fid]", root).forEach((el) => el.addEventListener("click", () => gotoFinding(el.dataset.fid)));
}

/* ------------------------------------------------------------------ right panel */
function tabsFor(mode, r) {
  const n = (x) => (x ? x.length : 0);
  const common = [
    ["agent", "ИИ-агент"],
    ...(r?.llm_used ? [["blackbox", "Чёрный ящик ИИ", llmCalls(cur()).length], ["compare", "ИИ против правил"]] : []),
    ["findings", "Находки", n(r?.findings)],
    ["rejected", "Отсеяно", n(r?.rejected), "red"],
    ["hypotheses", "Гипотезы", n(r?.hypotheses)],
  ];
  if (mode === "forensics") return [["overview", "Обзор"], ["timeline", "Хронология", n(r?.timeline)], ["iocs", "IoC", n(r?.iocs)],
    ["graph", "Граф связей"], ...common, ["report", "Справка"], ["audit", "Audit-лог", n(r?.audit)]];
  return [["overview", "Обзор"], ["graph", "Граф переводов"], ...common, ["requests", "Запросы", n(r?.requests)], ["report", "Справка"], ["audit", "Audit-лог", n(r?.audit)]];
}

function renderRight() {
  const c = cur();
  const body = $("#tab-body");
  if (state.cy) { state.cy.destroy(); state.cy = null; }
  const expOn = !!(c && c.result && c.result.report_md);
  $("#exp-md").setAttribute("aria-disabled", !expOn);
  $("#exp-json").setAttribute("aria-disabled", !expOn);
  $("#exp-print").disabled = !expOn;
  if (expOn) { $("#exp-md").href = `/api/cases/${c.caseId}/export.md`; $("#exp-json").href = `/api/cases/${c.caseId}/export.json`; }
  $("#case-kicker").textContent = c ? MODE_RU[state.mode] : "Материалы дела";
  if (!c) {
    $("#case-title").textContent = "Нет активного расследования";
    $("#case-sub").textContent = state.mode === "forensics" ? "Режим 1: загрузите логи/выгрузки или запустите демо" : "Режим 2: введите адрес/хэш или запустите демо";
    $("#tabs").innerHTML = "";
    body.innerHTML = $("#tab-body .placeholder") ? body.innerHTML : `<div class="placeholder"><div class="stamp">ДЕЛО НЕ ОТКРЫТО</div><h3>В этом режиме расследование ещё не запускалось</h3><p>Выберите один из готовых кейсов слева или загрузите свои данные.</p></div>`;
    return;
  }
  const r = c.result;
  $("#case-title").textContent = r?.title || c.title || "Расследование…";
  const variant = r?.inputs?.variant || c.badges?.variant, liveRun = r ? r.inputs?.live_llm : c.badges?.live;
  const badges = (variant ? ` · <span class="badge-var" title="перемешанный вариант кейса: новые идентификаторы, тот же сценарий">вариант №${variant}</span>` : "")
    + (liveRun ? ' · <span class="badge-live" title="ответы модели не берутся из кэша">живой прогон</span>' : "");
  $("#case-sub").innerHTML = `${esc(c.caseId)}${badges} · ${c.status === "running" ? '<span style="color:var(--accent)">идёт анализ…</span>' : c.status === "done" ? '<span style="color:var(--ok)">завершено</span>' : '<span style="color:var(--crit)">ошибка</span>'}` +
    (r ? ` · ${r.duration_s} с · ${r.llm_used ? `ИИ-агент: ${esc(r.llm_stats?.provider || "")} · шагов ${r.llm_stats?.agent_steps || 0}` : "режим правил (без ИИ)"}` : "");
  if (!r) { $("#tabs").innerHTML = ""; body.innerHTML = liveView(c); bindRefs(body); return; }
  const tabs = tabsFor(state.mode, r);
  if (!tabs.find((t) => t[0] === state.tab)) state.tab = "overview";
  $("#tabs").innerHTML = tabs.map(([k, t, cnt, cls]) =>
    `<button class="tab ${k === state.tab ? "active" : ""}" data-tab="${k}">${t}${cnt ? `<span class="cnt ${cls || ""}">${cnt}</span>` : ""}</button>`).join("");
  $$("#tabs .tab").forEach((b) => b.addEventListener("click", () => { state.tab = b.dataset.tab; renderRight(); }));
  const view = VIEWS[state.mode][state.tab] || VIEWS.common[state.tab];
  body.innerHTML = view ? view(r) : "";
  bindRefs(body);
  if (state.tab === "graph") (state.mode === "crypto" ? mountCryptoGraph : mountForensicGraph)(r);
  if (state.tab === "timeline") bindTimeline(r);
  if (state.tab === "findings") bindFindingFilter(r);
  if (state.tab === "agent") bindChat(r);
  if (state.tab === "compare") bindCompare(r);
}

function liveView(c) {
  const fs = Object.values(c.live.findings).sort((a, b) => (SEV_ORDER[a.severity] - SEV_ORDER[b.severity]));
  const hs = Object.values(c.live.hyp);
  return `<div class="kpis">
      <div class="kpi acc"><div class="v">${c.events.filter((e) => e.type === "tool_call").length}</div><div class="l">вызовов инструментов</div></div>
      <div class="kpi crit"><div class="v">${fs.filter((f) => f.status !== "rejected").length}</div><div class="l">находок</div></div>
      <div class="kpi warn"><div class="v">${fs.filter((f) => f.status === "rejected").length}</div><div class="l">снято самопроверкой</div></div>
      <div class="kpi"><div class="v">${hs.length}</div><div class="l">гипотез</div></div></div>
    ${agentLive(c)}
    <div class="grid-2"><div class="box"><h3>Находки в реальном времени</h3>${fs.map((f) => findingCard(f, true)).join("") || '<div class="muted">ожидание фазы анализа…</div>'}</div>
    <div class="box"><h3>Гипотезы</h3>${hs.map((h) => `<div style="margin-bottom:6px"><b>${h.id}</b> ${esc(h.question)}<br><span class="muted">${H_RU[h.status]}${h.reason ? " — " + esc(h.reason) : ""}</span></div>`).join("")}</div></div>`;
}

function agentLive(c) {
  const evs = c.events.filter((e) => ["agent_thought", "agent_action", "agent_start"].includes(e.type)).slice(-7);
  if (!evs.length) return "";
  return `<div class="box"><h3>ИИ-агент сейчас</h3><div class="trace">${evs.map(logLine).join("")}</div></div>`;
}

/* ------------------------------------------------------------------ common views */
function findingCard(f, compact = false) {
  const last = (f.critique || []).filter((c) => c.verdict !== "keep" || !compact);
  return `<div class="finding ${f.severity} ${f.status}" id="card-${f.id}">
    <div class="fh"><span class="fid">${f.id}</span><span class="sev ${f.severity}">${SEV_RU[f.severity]}</span>
      <span class="st ${f.status}">${ST_RU[f.status]}</span>${originTag(f)}<span class="ft">${esc(f.title)}</span></div>
    ${compact ? "" : `<div class="fd">${esc(f.description)}</div>
    <div class="meta"><span>уверенность ${Math.round(f.confidence * 100)}%</span><span>${esc(f.category)}</span>
      ${f.first_seen ? `<span>${esc(f.first_seen)} — ${esc(f.last_seen || "")}</span>` : ""}
      ${(f.mitre || []).length ? `<span>MITRE: ${f.mitre.map(esc).join(", ")}</span>` : ""}
      <span>доказательства: ${f.evidence_refs.map((r) => `<span class="ref" data-tc="${r}">${r}</span>`).join(", ")}</span></div>
    ${(f.artifacts || []).length ? `<div class="arts">${f.artifacts.slice(0, 6).map((a) => `<code>${esc(a)}</code>`).join("")}</div>` : ""}`}
    ${last.map((c) => `<div class="crit-note ${c.verdict}"><b>${c.by === "llm" ? "ИИ" : c.by === "gate" ? "гейт" : c.by === "audit" ? "аудит" : "правило самопроверки"}: ${verdictRu(c.verdict)}</b> — ${esc(c.reason)}</div>`).join("")}
  </div>`;
}
function originTag(f) {
  const o = ORIGIN_RU[f.origin];
  return o ? `<span class="origin ${o[1]}" title="кто сдал находку">${o[0]}</span>` : "";
}
const verdictRu = (v) => ({ reject: "снята", downgrade: "понижена", keep: "подтверждена", upgrade: "повышена" }[v] || v);

function viewFindings(r) {
  return `<div class="toolbar">
      <input type="search" id="f-search" placeholder="Поиск по находкам…">
      <select id="f-sev"><option value="">все уровни</option><option value="critical">критический</option><option value="high">высокий+</option><option value="medium">средний+</option></select>
      <span>${r.findings.length} подтверждено/понижено · ${r.rejected.length} снято</span></div>
    <div id="f-list">${r.findings.map((f) => findingCard(f)).join("")}</div>`;
}
function bindFindingFilter(r) {
  const apply = () => {
    const q = $("#f-search").value.toLowerCase(), sev = $("#f-sev").value;
    const max = sev ? SEV_ORDER[sev] : 9;
    $("#f-list").innerHTML = r.findings.filter((f) => SEV_ORDER[f.severity] <= max && (!q || JSON.stringify(f).toLowerCase().includes(q))).map((f) => findingCard(f)).join("");
    bindRefs($("#f-list"));
  };
  $("#f-search").addEventListener("input", apply);
  $("#f-sev").addEventListener("change", apply);
}
function viewRejected(r) {
  const down = r.findings.filter((f) => f.status === "downgraded");
  return `<div class="box"><h3>Почему это важно</h3><div class="muted">Агент намеренно делает детекторы чувствительными, а затем на фазе самопроверки
    опровергает ложные срабатывания: шум мониторинга, поисковые роботы, плановые задачи, публичные биржи, dust-атаки, связи без хронологии.
    Отброшенное не скрывается — следователь видит обоснование и может вернуть гипотезу.</div></div>
    ${r.rejected.map((f) => findingCard(f)).join("") || '<div class="muted">Ложных срабатываний нет.</div>'}
    ${down.length ? `<h3 class="muted" style="font-size:13px">Понижены в значимости</h3>${down.map((f) => findingCard(f)).join("")}` : ""}
    ${(r.alternative_explanations || []).length ? `<div class="box"><h3>Альтернативные объяснения (ИИ «адвокат дьявола»)</h3><ul>${r.alternative_explanations.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>` : ""}`;
}
function viewHypotheses(r) {
  return `<table class="tbl"><thead><tr><th>#</th><th>Вопрос следствия</th><th>Решение</th><th>Обоснование</th><th>Находки</th></tr></thead><tbody>
    ${r.hypotheses.map((h) => `<tr><td class="mono">${h.id}${h.source === "llm" ? " <span class='origin ai'>ИИ</span>" : ""}</td>
      <td>${esc(h.question)}</td><td style="white-space:nowrap">${H_RU[h.status]}</td><td>${linkify(esc(h.reason))}</td>
      <td>${h.finding_ids.map((x) => `<span class="ref" data-fid="${x}">${x}</span>`).join(" ")}</td></tr>`).join("")}</tbody></table>`;
}
function viewAudit(r) {
  return `<div class="muted" style="margin-bottom:8px">Append-only журнал вызовов инструментов. Любая находка обязана ссылаться на успешный вызов отсюда —
    иначе она отклоняется движком (provenance gate). Хэш BLAKE2b фиксирует вывод инструмента.</div>
    <table class="tbl"><thead><tr><th>ID</th><th>Фаза</th><th>Инструмент</th><th>Параметры</th><th>Статус</th><th>Результат</th><th>Хэш вывода</th><th>мс</th></tr></thead><tbody>
    ${r.audit.map((a) => `<tr><td class="mono">${a.tool_call_id}</td><td>${esc(a.phase || "")}</td><td class="mono">${esc(a.tool)}</td>
      <td class="mono">${esc(Object.entries(a.params || {}).map(([k, v]) => `${k}=${v}`).join(", ").slice(0, 120))}</td>
      <td>${a.status === "ok" ? '<span style="color:var(--ok)">ok</span>' : `<span style="color:var(--crit)">${esc(a.status)}</span>`}</td>
      <td>${esc(a.summary || a.error || "")}</td><td class="mono">${esc((a.output_hash || "").slice(0, 16))}</td><td>${a.duration_ms ?? ""}</td></tr>`).join("")}</tbody></table>`;
}
function viewReport(r) {
  return `<div class="md">${md(r.report_md || "")}</div>`;
}

/* ------------------------------------------------------------------ forensics views */
function fOverview(r) {
  const act = r.findings;
  const crit = act.filter((f) => f.severity === "critical").length, high = act.filter((f) => f.severity === "high").length;
  const recs = (r.manifest || []).reduce((s, m) => s + m.records, 0);
  const chain = [...act].filter((f) => SEV_ORDER[f.severity] <= 2).sort((a, b) => (a.first_seen || "").localeCompare(b.first_seen || ""));
  const ai = r.ai_report;
  return `<div class="kpis">
    <div class="kpi crit"><div class="v">${crit}</div><div class="l">критических находок</div></div>
    <div class="kpi warn"><div class="v">${high}</div><div class="l">высокого уровня</div></div>
    <div class="kpi ok"><div class="v">${r.rejected.length}</div><div class="l">ложных срабатываний снято</div></div>
    <div class="kpi acc"><div class="v">${(r.iocs || []).length}</div><div class="l">IoC</div></div>
    <div class="kpi"><div class="v">${fmt(recs)}</div><div class="l">записей проанализировано</div></div>
    <div class="kpi"><div class="v">${r.duration_s} с</div><div class="l">время анализа</div></div></div>
    ${variantNote(r)}
    ${ai ? `<div class="box lead"><h3>Резюме (ИИ, с привязкой к находкам)</h3><p>${esc(ai.executive_summary)}</p>
      <ul>${ai.key_conclusions.map((c) => `<li>${esc(c.text)} ${c.finding_ids.map((x) => `<span class="ref" data-fid="${x}">${x}</span>`).join(" ")}</li>`).join("")}</ul></div>` : ""}
    <div class="grid-2">
      <div class="box"><h3>Цепочка атаки (по времени)</h3>
        ${chain.map((f) => `<div class="tl-item ${f.severity}" style="margin-left:14px"><div class="tl-h"><span class="tl-ts">${esc((f.first_seen || "").slice(11, 16))}</span>
          <span class="sev ${f.severity}">${SEV_RU[f.severity]}</span><span class="ref" data-fid="${f.id}">${f.id}</span><span class="muted">${esc(f.category)}</span></div>
          <div style="font-size:12px;margin-top:2px">${esc(f.title)}</div></div>`).join("")}
      </div>
      <div>
        <div class="box"><h3>Отсеяно самопроверкой</h3>${r.rejected.map((f) => `<div style="margin-bottom:8px"><span class="ref" data-fid="${f.id}">${f.id}</span> <s class="muted">${esc(f.title)}</s><br><span style="font-size:12px;color:var(--warn)">${esc(f.critique.at(-1)?.reason || "")}</span></div>`).join("") || '<span class="muted">—</span>'}</div>
        <div class="box"><h3>Исследованные объекты (SHA-256)</h3><table class="tbl"><tbody>${(r.manifest || []).map((m) => `<tr><td class="mono">${r.inputs?.demo ? `<a class="ref" data-cfile="${esc(m.file)}" title="сырые данные этого дела">${esc(m.file)}</a>` : esc(m.file)}</td><td>${esc(m.type)}</td><td>${m.records}</td><td class="mono">${esc(m.sha256.slice(0, 16))}…</td></tr>`).join("")}</tbody></table></div>
        <div class="box"><h3>MITRE ATT&CK</h3>${(r.mitre || []).map((m) => `<span class="st" style="margin:0 4px 4px 0;display:inline-block">${esc(m.id)} ×${m.count}</span>`).join("")}</div>
      </div></div>`;
}

function fTimeline(r) {
  return `<div class="toolbar">
      <label class="toggle"><input type="checkbox" id="tl-noise"><span></span> показать отсеянный шум</label>
      <select id="tl-sev"><option value="4">все уровни</option><option value="1">высокий+</option><option value="0">только критические</option></select>
      <input type="search" id="tl-q" placeholder="Фильтр: IP, пользователь, команда…">
      <span id="tl-count"></span></div><div class="tl" id="tl"></div>`;
}
function bindTimeline(r) {
  const draw = () => {
    const noise = $("#tl-noise").checked, max = +$("#tl-sev").value, q = $("#tl-q").value.toLowerCase();
    const items = r.timeline.filter((e) => (noise || e.status !== "rejected") && SEV_ORDER[e.severity] <= max && (!q || (e.text + e.finding).toLowerCase().includes(q)));
    let prev = null, html = "";
    for (const e of items) {
      if (prev && (new Date(e.ts.replace(" ", "T")) - new Date(prev.replace(" ", "T"))) > 30 * 60e3) html += `<div class="tl-gap">⋯ перерыв ${Math.round((new Date(e.ts.replace(" ", "T")) - new Date(prev.replace(" ", "T"))) / 60e3)} мин</div>`;
      prev = e.ts;
      html += `<div class="tl-item ${e.severity} ${e.status}"><div class="tl-h"><span class="tl-ts">${esc(e.ts)}</span><span class="sev ${e.severity}">${SEV_RU[e.severity]}</span>
        <span class="ref" data-fid="${e.finding_id}">${e.finding_id}</span><span>${esc(e.finding)}</span>${e.status === "rejected" ? '<span class="st rejected">шум</span>' : ""}<span class="tl-src">${esc(e.source)}</span></div>
        <div class="tl-text">${esc(e.text)}</div></div>`;
    }
    $("#tl").innerHTML = html || '<div class="muted">Нет событий под фильтр</div>';
    $("#tl-count").textContent = `${items.length} из ${r.timeline.length}`;
    bindRefs($("#tl"));
  };
  ["tl-noise", "tl-sev", "tl-q"].forEach((id) => $("#" + id).addEventListener("input", draw));
  draw();
}
function fIocs(r) {
  return `<div class="toolbar"><span>Индикаторы извлечены только из подтверждённых находок (средний уровень и выше); внутренние адреса исключены.</span>
    <button class="btn small" id="ioc-copy">Копировать списком</button></div>
    <table class="tbl"><thead><tr><th>Тип</th><th>Значение</th><th>Значимость</th><th>Находки</th></tr></thead><tbody>
    ${r.iocs.map((i) => `<tr><td>${esc(i.type)}</td><td class="mono">${esc(i.value)}</td><td><span class="sev ${i.severity}">${SEV_RU[i.severity]}</span></td>
      <td>${i.findings.map((x) => `<span class="ref" data-fid="${x}">${x}</span>`).join(" ")}${i.source ? `<span class="muted"> ${esc(i.source)}</span>` : ""}</td></tr>`).join("")}</tbody></table>`;
}

/* ------------------------------------------------------------------ crypto views */
const ROLE_COLOR = { seed: "#cf2f1a", drop: "#e0751c", consolidation: "#a3306a", exit: "#16181c", obfuscation: "#4338a8",
  victim: "#2a7a4b", public: "#a19f97", excluded: "#d3cfc3", service: "#6b7f90", recipient: "#5d6068" };

function cOverview(r) {
  const t = r.taint || {};
  const nodes = Object.fromEntries((r.graph?.nodes || []).map((n) => [n.id, n]));
  const exits = Object.entries(t.exits || {}).sort((a, b) => b[1] - a[1]);
  const reached = exits.reduce((s, [, v]) => s + v, 0);
  const remain = Object.values(t.remaining || {}).reduce((s, v) => s + v, 0);
  const stolen = t.stolen_total || 0;
  const other = Math.max(0, stolen - reached - remain);
  const palette = ["#16181c", "#1f6f8b", "#e0751c", "#a3306a", "#2a7a4b", "#9a7c06", "#5d6068"];
  const parts = exits.map(([a, v], i) => ({ label: nodes[a]?.label || short(a), v, c: nodes[a]?.role === "obfuscation" ? "#4338a8" : palette[i % palette.length] }));
  if (remain > 1) parts.push({ label: "Остаток на кошельках цепочки", v: remain, c: "#cf2f1a" });
  if (other > 1) parts.push({ label: "Прочее / вне графа", v: other, c: "#bfbaab" });
  const ai = r.ai_report;
  const hist = r.behavior?.histogram;
  const hmax = hist ? Math.max(...Object.values(hist)) : 0;
  const win = r.behavior?.window_utc || [];
  return `<div class="kpis">
    <div class="kpi crit"><div class="v">${fmt(stolen)}</div><div class="l">USDT от потерпевших</div></div>
    <div class="kpi warn"><div class="v">${stolen ? Math.round(reached / stolen * 100) : 0}%</div><div class="l">дошло до точек вывода/сокрытия</div></div>
    <div class="kpi acc"><div class="v">${(r.requests || []).length}</div><div class="l">запросов в сервисы</div></div>
    <div class="kpi"><div class="v">${(r.graph?.nodes || []).length}</div><div class="l">узлов в графе</div></div>
    <div class="kpi ok"><div class="v">${r.rejected.length}</div><div class="l">ложных связей снято</div></div>
    <div class="kpi"><div class="v">${r.duration_s} с</div><div class="l">время анализа</div></div></div>
    ${r.inputs?.demo ? `<div class="box note"><b>Демо</b>Синтетические адреса и вымышленные сервисы. Источник данных: ${esc(r.data_source)} · <a class="ref" data-cfile="transactions.json">переводы этого дела (JSON)</a></div>${variantNote(r)}` : `<div class="box">Источник данных: ${esc(r.data_source)}</div>`}
    ${ai ? `<div class="box lead"><h3>Резюме (ИИ, с привязкой к находкам)</h3><p>${esc(ai.executive_summary)}</p>
      <ul>${ai.key_conclusions.map((c) => `<li>${esc(c.text)} ${c.finding_ids.map((x) => `<span class="ref" data-fid="${x}">${x}</span>`).join(" ")}</li>`).join("")}</ul></div>` : ""}
    <div class="box"><h3>Куда ушли средства потерпевших (pro-rata анализ)</h3>
      <div class="stack">${parts.map((p) => `<div style="width:${(p.v / Math.max(stolen, 1)) * 100}%;background:${p.c}" title="${esc(p.label)}: ${fmt(p.v)} USDT">${p.v / stolen > 0.08 ? kfmt(p.v) : ""}</div>`).join("")}</div>
      <div class="stack-legend">${parts.map((p) => `<i style="background:${p.c}"></i><span>${esc(p.label)}</span><b>${fmt(p.v, 2)} USDT</b>`).join("")}</div></div>
    <div class="grid-2">
      <div class="box"><h3>Ключевые цепочки</h3>${(r.paths || []).map((p) => `<div class="path"><span class="amt">≈${fmt(p.amount)} USDT</span>${p.path.map((a) => `<span title="${esc(a)}" style="color:${ROLE_COLOR[nodes[a]?.role] || "#5d6068"}">${esc(nodes[a]?.label ? nodes[a].label.split(" — ")[0].slice(0, 22) : short(a))}</span>`).join(' <span class="arrow">→</span> ')}</div>`).join("") || '<span class="muted">—</span>'}</div>
      <div class="box"><h3>Поведенческий профиль оператора</h3>
        ${hist ? `<div class="hist">${Array.from({ length: 24 }, (_, h) => `<div class="${h >= win[0] && h < win[1] ? "hl" : ""}" style="height:${(hist[h] / hmax) * 100}%" title="${h}:00 UTC — ${hist[h]} оп."></div>`).join("")}</div>
        <div class="hist-x">${Array.from({ length: 24 }, (_, h) => `<span>${h % 3 === 0 ? h : ""}</span>`).join("")}</div>
        <p style="font-size:12px">Окно активности: <b>${String(win[0]).padStart(2, "0")}:00–${String(win[1]).padStart(2, "0")}:00 UTC</b>${r.behavior.tz_guess ? `; при рабочем дне с 09:00 — вероятный часовой пояс <b>${r.behavior.tz_guess}</b>` : ""}.</p>` : '<span class="muted">недостаточно операций</span>'}
        ${(r.bursts || []).length ? `<table class="tbl"><thead><tr><th>Адрес</th><th>Пачка</th><th>Время (UTC)</th><th>Сумма</th></tr></thead><tbody>${r.bursts.map((b) => `<tr><td class="mono">${short(b.address)}</td><td>${b.count} оп.</td><td class="mono">${esc(b.start.slice(5))}–${esc(b.end.slice(11))}</td><td>${fmt(b.amount)}</td></tr>`).join("")}</tbody></table>` : ""}
      </div></div>`;
}

function cRequests(r) {
  if (!(r.requests || []).length) return '<div class="muted">Точек вывода с подтверждённым поступлением средств не выявлено.</div>';
  return r.requests.map((q, i) => `<div class="box"><div class="row"><h3 style="margin:0">${esc(q.org)} — ≈${fmt(q.amount, 2)} USDT</h3>
    <button class="btn small" data-copy="${i}">Копировать текст</button></div><div class="md request">${md(q.text)}</div></div>`).join("");
}

/* ------------------------------------------------------------------ graphs */
function graphShell(legend, filters) {
  return `<div class="graph-wrap"><div><div class="legend">${legend}</div><div class="toolbar">${filters}</div><div id="cy" class="cy" style="height:calc(100% - 70px)"></div></div>
    <div class="graph-side" id="g-side"><div class="box"><h3>Карточка узла</h3><div class="muted">Кликните по узлу графа</div></div></div></div>`;
}

function cGraph(r) {
  const roles = r.graph.roles || {};
  const legend = Object.entries(roles).map(([k, v]) => `<span><i style="background:${ROLE_COLOR[k]}"></i>${esc(v)}</span>`).join("") +
    `<span><i style="background:#cf2f1a;height:3px;width:16px"></i>средства потерпевших</span>`;
  const filters = `<label class="toggle"><input type="checkbox" id="g-hide-ex" checked><span></span> скрыть исключённое</label>
    <label class="toggle"><input type="checkbox" id="g-taint"><span></span> только средства потерпевших</label>
    <label class="toggle"><input type="checkbox" id="g-hide-v"><span></span> скрыть потерпевших</label>
    <label class="toggle"><input type="checkbox" id="g-lbl" checked><span></span> суммы на рёбрах</label>
    <span>мин. сумма <input type="range" id="g-min" min="0" max="5000" step="100" value="0" style="vertical-align:middle;accent-color:var(--accent)"> <b id="g-min-v">0</b></span>
    <button class="btn small" id="g-fit">Вписать</button>`;
  return graphShell(legend, filters);
}

function mountCryptoGraph(r) {
  const nodes = r.graph.nodes, edges = r.graph.edges;
  const byHop = {};
  nodes.forEach((n) => (byHop[n.hop] = byHop[n.hop] || []).push(n));
  const pos = {};
  const prio = { seed: 0, consolidation: 1, drop: 2, exit: 3, obfuscation: 4, recipient: 5, service: 6, victim: 7, public: 8, excluded: 9 };
  Object.entries(byHop).forEach(([hop, list]) => {
    list.sort((a, b) => (prio[a.role] - prio[b.role]) || (b.tainted - a.tainted) || (b.in_sum - a.in_sum));
    const gap = Math.max(64, Math.min(95, 700 / list.length));
    list.forEach((n, i) => (pos[n.id] = { x: (+hop + 1) * 260, y: (i - (list.length - 1) / 2) * gap }));
  });
  const maxAmt = Math.max(...edges.map((e) => e.amount), 1);
  const els = [
    ...nodes.map((n) => ({ data: { id: n.id, lbl: n.label ? n.label.split(" — ")[0].replace(/\s*\(вымышл\.\)/, "").slice(0, 24) : n.short, role: n.role, size: 22 + 8 * Math.log10(1 + Math.max(n.in_sum, n.out_sum || 0)), color: ROLE_COLOR[n.role], tainted: n.tainted, raw: n }, position: pos[n.id] })),
    ...edges.map((e, i) => ({ data: { id: "e" + i, source: e.source, target: e.target, amount: e.amount, tainted: e.tainted, excluded: e.excluded,
      w: 1 + 7 * Math.sqrt(e.amount / maxAmt), lbl: `${kfmt(e.amount)}${e.count > 1 ? " ×" + e.count : ""}`, raw: e } })),
  ];
  const cy = (state.cy = cytoscape({
    container: $("#cy"), elements: els, layout: { name: "preset", fit: true, padding: 30 }, wheelSensitivity: 0.25, minZoom: 0.15, maxZoom: 3,
    style: [
      { selector: "node", style: { "background-color": "data(color)", width: "data(size)", height: "data(size)", label: "data(lbl)", color: "#16181c", "font-size": 10,
        "font-family": "Bahnschrift, Segoe UI, sans-serif", "text-valign": "bottom", "text-margin-y": 4, "text-outline-color": "#ffffff", "text-outline-width": 2.5,
        "border-width": 2, "border-color": "#ffffff" } },
      { selector: 'node[role="seed"]', style: { "border-color": "#16181c", "border-width": 3, shape: "diamond", "font-weight": "bold" } },
      { selector: 'node[role="exit"]', style: { shape: "rectangle", "border-color": "#e2441c", "border-width": 3, "font-weight": "bold" } },
      { selector: 'node[role="obfuscation"]', style: { shape: "hexagon" } },
      { selector: 'node[role="excluded"]', style: { "border-style": "dashed", "border-color": "#a19f97", color: "#8a8c92" } },
      { selector: "edge", style: { width: "data(w)", "line-color": "#b8b3a4", "target-arrow-color": "#b8b3a4", "target-arrow-shape": "triangle", "curve-style": "bezier",
        "arrow-scale": 0.8, opacity: 0.9, "font-size": 9, "font-family": "Cascadia Mono, Consolas, monospace", color: "#3a3e46", "text-outline-color": "#ffffff",
        "text-outline-width": 2.5, "text-rotation": "autorotate" } },
      { selector: "edge[tainted > 0]", style: { "line-color": "#cf2f1a", "target-arrow-color": "#cf2f1a", opacity: 0.95, color: "#a3200f" } },
      { selector: "edge.lbl", style: { label: "data(lbl)" } },
      { selector: "edge[?excluded]", style: { "line-style": "dashed", "line-color": "#d3cfc3", "target-arrow-color": "#d3cfc3" } },
      { selector: ":selected", style: { "overlay-color": "#e2441c", "overlay-opacity": 0.18, "overlay-padding": 6 } },
      { selector: ".faded", style: { opacity: 0.12 } },
      { selector: ".hidden", style: { display: "none" } },
    ],
  }));
  const apply = () => {
    const hideEx = $("#g-hide-ex").checked, onlyT = $("#g-taint").checked, hideV = $("#g-hide-v").checked, lbl = $("#g-lbl").checked, min = +$("#g-min").value;
    $("#g-min-v").textContent = min;
    cy.batch(() => {
      cy.elements().removeClass("hidden");
      cy.nodes().forEach((n) => {
        const d = n.data("raw");
        if ((hideEx && d.role === "excluded") || (hideV && (d.role === "victim" || d.role === "public")) || (onlyT && d.tainted <= 0 && d.role !== "victim" && d.role !== "public")) n.addClass("hidden");
      });
      cy.edges().forEach((e) => {
        const d = e.data("raw");
        if (d.amount < min || (onlyT && d.tainted <= 0) || (hideEx && d.excluded)) e.addClass("hidden");
        e.toggleClass("lbl", lbl && (d.tainted > 0 || edges.length < 40));
      });
    });
  };
  ["g-hide-ex", "g-taint", "g-hide-v", "g-lbl", "g-min"].forEach((id) => $("#" + id).addEventListener("input", apply));
  $("#g-fit").addEventListener("click", () => cy.fit(cy.elements(":visible"), 30));
  apply();
  cy.fit(cy.elements(":visible"), 30);
  cy.on("tap", "node", (ev) => { highlight(cy, ev.target); cryptoNodeCard(r, ev.target.data("raw")); });
  cy.on("tap", "edge", (ev) => edgeCard(ev.target.data("raw"), r));
  cy.on("tap", (ev) => { if (ev.target === cy) cy.elements().removeClass("faded"); });
  const seed = cy.getElementById(r.seed);
  if (seed.length) cryptoNodeCard(r, seed.data("raw"));
}
function highlight(cy, node) {
  cy.elements().addClass("faded");
  node.closedNeighborhood().removeClass("faded");
}
function cryptoNodeCard(r, n) {
  const ins = r.graph.edges.filter((e) => e.target === n.id), outs = r.graph.edges.filter((e) => e.source === n.id);
  const nodes = Object.fromEntries(r.graph.nodes.map((x) => [x.id, x]));
  const row = (e, dir) => { const o = nodes[dir === "in" ? e.source : e.target]; return `<tr${e.excluded ? ' class="noise"' : ""}><td>${dir === "in" ? "←" : "→"}</td><td class="mono" title="${esc(o?.id)}">${esc(o?.label?.split(" — ")[0]?.slice(0, 18) || o?.short)}</td><td>${fmt(e.amount, 2)}</td><td>${e.count}</td><td style="color:${e.tainted > 0 ? "var(--crit)" : "var(--muted)"}">${fmt(e.tainted)}</td></tr>`; };
  $("#g-side").innerHTML = `<div class="box node-card"><h3>${esc(n.role_ru)}</h3>
    ${n.label ? `<div style="font-weight:600">${esc(n.label)}</div>` : ""}
    <div class="addr">${esc(n.id)} <a class="ref" id="copy-addr">копировать</a></div>
    <div class="muted" style="font-size:11px">Риск-скор ${n.risk}/100</div><div class="risk-bar"><i style="width:${n.risk}%"></i></div>
    <div class="kv"><div>Хоп от исходного</div><div>${n.hop}</div><div>Получено</div><div>${fmt(n.in_sum, 2)} USDT (${n.in_count} оп.)</div>
      <div>Отправлено</div><div>${fmt(n.out_sum, 2)} USDT (${n.out_count} оп.)</div><div>Средства потерпевших</div><div style="color:var(--crit)">${fmt(n.tainted, 2)} USDT</div>
      <div>Всего операций</div><div>${n.total_tx != null ? fmt(n.total_tx) : "н/д"}</div><div>Отправителей (набл.)</div><div>${n.observed_senders}</div>
      <div>Период</div><div class="mono">${esc(n.first_ts || "—")}<br>${esc(n.last_ts || "")}</div><div>Источник данных</div><div>${esc(n.source || "—")}</div></div>
    ${n.findings.length ? `<div style="margin-top:8px">Находки: ${n.findings.map((x) => `<span class="ref" data-fid="${x}">${x}</span>`).join(" ")}</div>` : ""}
    </div><div class="box"><h3>Переводы</h3><table class="tbl"><thead><tr><th></th><th>Контрагент</th><th>USDT</th><th>оп.</th><th>потерп.</th></tr></thead>
    <tbody>${ins.map((e) => row(e, "in")).join("")}${outs.map((e) => row(e, "out")).join("")}</tbody></table></div>`;
  $("#copy-addr").addEventListener("click", () => navigator.clipboard?.writeText(n.id));
  bindRefs($("#g-side"));
}
function edgeCard(e, r) {
  $("#g-side").innerHTML = `<div class="box"><h3>Связь ${e.excluded ? "(исключена самопроверкой)" : ""}</h3>
    <div class="kv"><div>От</div><div class="mono">${esc(short(e.source))}</div><div>Кому</div><div class="mono">${esc(short(e.target))}</div>
    <div>Сумма</div><div>${fmt(e.amount, 2)} USDT, ${e.count} оп.</div><div>Средства потерпевших</div><div style="color:var(--crit)">${fmt(e.tainted, 2)}</div>
    <div>Период</div><div class="mono">${esc(e.first)} — ${esc(e.last)}</div></div></div>
    <div class="box"><h3>Транзакции</h3><table class="tbl"><tbody>${e.txs.map((t) => `<tr><td class="mono">${esc(t.ts)}</td><td>${fmt(t.amount, 2)}</td><td class="mono" title="${esc(t.hash)}">${esc(t.hash.slice(0, 14))}…</td></tr>`).join("")}</tbody></table></div>`;
}

const F_COLOR = { host: "#16181c", ip_external: "#cf2f1a", ip_internal: "#2a7a4b", user: "#b8860b", file: "#4338a8", url: "#e0751c" };
const F_RU = { host: "Узел (сервер)", ip_external: "Внешний IP", ip_internal: "Внутренний IP", user: "Учётная запись", file: "Файл", url: "URL" };
function fGraph() {
  const legend = Object.entries(F_RU).map(([k, v]) => `<span><i style="background:${F_COLOR[k]}"></i>${v}</span>`).join("") + "<span>толщина рамки — риск</span>";
  return graphShell(legend, `<label class="toggle"><input type="checkbox" id="g-hide-noise" checked><span></span> скрыть отсеянное</label><button class="btn small" id="g-fit">Вписать</button>`);
}
function mountForensicGraph(r) {
  const rejectedTitles = new Set(r.rejected.map((f) => f.title));
  const g = r.graph;
  const isNoise = (n) => n.signals.length && n.signals.every((s) => rejectedTitles.has(s));
  const els = [
    ...g.nodes.map((n) => ({ data: { id: n.id, lbl: n.label.length > 28 ? n.label.slice(0, 26) + "…" : n.label, color: F_COLOR[n.type] || "#999", risk: n.risk,
      bw: n.risk >= 90 ? 3.5 : n.risk >= 70 ? 2 : 0, size: 20 + n.risk / 4, noise: isNoise(n), raw: n } })),
    ...g.edges.map((e, i) => ({ data: { id: "e" + i, source: e.source, target: e.target, lbl: e.label } })),
  ];
  const cy = (state.cy = cytoscape({
    container: $("#cy"), elements: els, wheelSensitivity: 0.25,
    layout: { name: "cose", animate: false, nodeRepulsion: 9000, idealEdgeLength: 110, padding: 30, randomize: false },
    style: [
      { selector: "node", style: { "background-color": "data(color)", label: "data(lbl)", width: "data(size)", height: "data(size)", color: "#16181c", "font-size": 10,
        "font-family": "Bahnschrift, Segoe UI, sans-serif", "text-valign": "bottom", "text-margin-y": 4, "text-outline-color": "#ffffff", "text-outline-width": 2.5,
        "border-color": "#e2441c", "border-width": "data(bw)" } },
      { selector: 'node[id^="host:"]', style: { shape: "rectangle", width: 54, height: 34, "font-weight": "bold" } },
      { selector: "node[?noise]", style: { opacity: 0.4, "border-width": 0 } },
      { selector: "edge", style: { width: 1.5, "line-color": "#b8b3a4", "target-arrow-color": "#b8b3a4", "target-arrow-shape": "triangle", "curve-style": "bezier", label: "data(lbl)",
        "font-size": 8, "font-family": "Cascadia Mono, Consolas, monospace", color: "#5d6068", "text-outline-color": "#ffffff", "text-outline-width": 2.5, "text-rotation": "autorotate" } },
      { selector: ":selected", style: { "overlay-color": "#e2441c", "overlay-opacity": 0.18, "overlay-padding": 6 } },
      { selector: ".faded", style: { opacity: 0.12 } }, { selector: ".hidden", style: { display: "none" } },
    ],
  }));
  const apply = () => {
    const hide = $("#g-hide-noise").checked;
    cy.nodes().forEach((n) => n.toggleClass("hidden", hide && n.data("noise")));
  };
  $("#g-hide-noise").addEventListener("input", () => { apply(); cy.fit(cy.elements(":visible"), 30); });
  $("#g-fit").addEventListener("click", () => cy.fit(cy.elements(":visible"), 30));
  apply();
  cy.fit(cy.elements(":visible"), 30);
  cy.on("tap", "node", (ev) => {
    highlight(cy, ev.target);
    const n = ev.target.data("raw");
    const related = [...r.findings, ...r.rejected].filter((f) => f.entities.includes(n.id));
    $("#g-side").innerHTML = `<div class="box node-card"><h3>${F_RU[n.type] || n.type}</h3><div class="addr">${esc(n.label)}</div>
      <div class="muted" style="font-size:11px">Риск ${n.risk}/100</div><div class="risk-bar"><i style="width:${n.risk}%"></i></div></div>
      <div class="box"><h3>Связанные находки</h3>${related.map((f) => findingCard(f, true)).join("") || '<span class="muted">—</span>'}</div>`;
    bindRefs($("#g-side"));
  });
  cy.on("tap", (ev) => { if (ev.target === cy) cy.elements().removeClass("faded"); });
}

/* ------------------------------------------------------------------ AI agent view + chat */
function viewAgent(r) {
  const st = r.llm_stats || {};
  const c = cur();
  const evs = (c?.events || []).filter((e) => ["agent_start", "agent_thought", "agent_action", "agent_end", "provenance_rejected", "chat_question", "chat_answer"].includes(e.type)
    || (e.type === "llm") || (e.type === "critique" && e.data?.by === "llm") || (e.type === "hypothesis_resolved" && (e.message || "").includes("[ИИ]")));
  const byOrigin = (o) => [...r.findings, ...r.rejected].filter((f) => f.origin === o).length;
  const aiCrit = [...r.findings, ...r.rejected].reduce((n, f) => n + (f.critique || []).filter((x) => x.by === "llm").length, 0);
  const prov = (c?.events || []).filter((e) => e.type === "provenance_rejected").length;
  const agentCalls = (r.audit || []).filter((a) => a.by === "agent").length;
  if (!r.llm_used) {
    return `<div class="box"><h3>ИИ-агент не участвовал</h3><p class="muted">Кейс выполнен в режиме правил (ИИ выключен или ключ не настроен).
      Добавьте бесплатный <code>GEMINI_API_KEY</code> (aistudio.google.com) или локальную модель Ollama в <code>.env</code> и перезапустите кейс.</p></div>`;
  }
  return `<div class="kpis">
      <div class="kpi acc"><div class="v">${st.agent_steps || 0}</div><div class="l">шагов агента</div></div>
      <div class="kpi acc"><div class="v">${agentCalls}</div><div class="l">инструментов выбрал ИИ</div></div>
      <div class="kpi crit"><div class="v">${byOrigin("agent")}</div><div class="l">находок сдал ИИ</div></div>
      <div class="kpi warn"><div class="v">${aiCrit}</div><div class="l">вердиктов ИИ-критика</div></div>
      <div class="kpi ok"><div class="v">${prov}</div><div class="l">отклонено provenance-гейтом</div></div>
      <div class="kpi"><div class="v">${st.calls || 0}${st.cached ? `<small> (${st.cached} кэш)</small>` : ""}</div><div class="l">обращений к модели</div></div></div>
    <div class="box"><h3>Модель и сессии</h3><div class="kv2"><span>Провайдер</span><b>${esc(st.provider || "—")}</b>
      <span>Модели</span><b>${(st.models || []).map(esc).join(", ") || "—"}</b>
      <span>Токены</span><b>вход ${fmt(st.tokens_in)} · выход ${fmt(st.tokens_out)}</b></div>
      <table class="tbl" style="margin-top:8px"><thead><tr><th>Роль</th><th>Фаза</th><th>Шагов</th><th>Запросов к модели</th><th>Время</th><th></th></tr></thead><tbody>
      ${(st.sessions || []).map((x) => `<tr><td>${esc(x.role)}</td><td>${esc(x.phase || "")}</td><td>${x.steps}</td><td>${x.llm_calls}${x.cached ? ` (кэш ${x.cached})` : ""}</td><td>${x.duration_s} с</td><td>${x.ok ? "✓" : "фолбэк"}</td></tr>`).join("")}</tbody></table>
      <p class="muted" style="font-size:12px;margin:8px 0 0">Находки: ИИ-агент — ${byOrigin("agent")}, экстракторы (режим правил) — ${byOrigin("rules")}, добраны аудитом покрытия — ${byOrigin("coverage_audit")}.
      Каждая находка ИИ проверяется provenance-гейтом и правилами самопроверки.</p></div>
    ${r.alternative_narrative ? `<div class="box alt"><h3>Альтернативная версия («адвокат дьявола»)</h3><p>${linkify(esc(r.alternative_narrative))}</p></div>` : ""}
    <div class="box chat"><h3>Спросить агента о деле</h3>
      <div class="chat-log" id="chat-log">${(c?.chat || []).map(chatBubble).join("") || '<div class="muted">Например: «Когда злоумышленник впервые получил доступ и откуда?», «Какие данные утекли?», «Куда ушли деньги потерпевших и что запросить у биржи?»</div>'}</div>
      <form id="chat-form" class="chat-form"><input id="chat-q" placeholder="Вопрос следователя…" autocomplete="off" maxlength="1000"><button class="btn primary">Спросить</button></form></div>
    <div class="box"><h3>Ход рассуждений агента</h3><div class="trace">${evs.map(logLine).join("") || '<span class="muted">—</span>'}</div></div>`;
}
function chatBubble(m) {
  if (m.role === "q") return `<div class="bubble q">${esc(m.text)}</div>`;
  const steps = (m.trace || []).filter((e) => e.type === "agent_action").map((e) => `<div>→ ${esc(e.data?.tool)}${e.data?.rationale ? ": " + esc(e.data.rationale) : ""}</div>`).join("");
  return `<div class="bubble a">${linkify(esc(m.text)).replace(/\n/g, "<br>")}${steps ? `<details><summary>как агент нашёл ответ (${(m.trace || []).filter((e) => e.type === "agent_action").length} действий)</summary>${steps}</details>` : ""}</div>`;
}
function bindChat(r) {
  const form = $("#chat-form");
  if (!form) return;
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const c = cur();
    const q = $("#chat-q").value.trim();
    if (!q || !c) return;
    c.chat = c.chat || [];
    c.chat.push({ role: "q", text: q });
    $("#chat-q").value = "";
    const logEl = $("#chat-log");
    logEl.innerHTML = c.chat.map(chatBubble).join("") + '<div class="bubble a muted">агент изучает материалы дела…</div>';
    logEl.scrollTop = logEl.scrollHeight;
    try {
      const resp = await fetch(`/api/cases/${c.caseId}/chat`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ question: q }) });
      const j = await resp.json();
      c.chat.push(resp.ok ? { role: "a", text: j.answer, trace: j.trace } : { role: "a", text: "Ошибка: " + (j.detail || resp.statusText) });
      if (resp.ok) { const cc = await (await fetch(`/api/cases/${c.caseId}`)).json(); c.result = cc.result; c.events = cc.events || c.events; }
    } catch (err) { c.chat.push({ role: "a", text: "Ошибка сети: " + err }); }
    renderRight();
    renderLog();
    const l2 = $("#chat-log"); if (l2) l2.scrollTop = l2.scrollHeight;
  });
}

function variantNote(r) {
  const v = r.inputs?.variant_summary;
  if (!v) return "";
  const ex = (v.examples || []).slice(0, 3).map(([a, b]) => `<code>${esc(short(a))}</code> → <code>${esc(short(b))}</code>`).join(", ");
  const what = v.ip_changed != null
    ? `заменено IP-адресов: ${v.ip_changed}${v.host ? `, узел ${esc(v.host[0])} → ${esc(v.host[1])}` : ""}`
    : `заменено адресов: ${v.addresses_changed}, хэшей транзакций: ${v.hashes_changed}, даты сдвинуты на ${v.days_shift > 0 ? "+" : ""}${v.days_shift} сут.`;
  return `<div class="box note"><b>Вариант №${v.seed}</b>Данные сгенерированы при запуске: ${what}. Например: ${ex}.
    Сценарий тот же, но таких данных модель никогда не видела — заготовленный ответ здесь невозможен.</div>`;
}

const prettyJson = (s) => { try { return JSON.stringify(JSON.parse(s), null, 1); } catch { return s; } };

function viewBlackbox(r) {
  const calls = llmCalls(cur());
  const s = callStats(calls);
  const intro = s.live === 0 && s.cached
    ? `<div class="box note"><b>Воспроизведение</b>Все ${s.cached} ответов модели взяты из кэша: они записаны при прошлом живом запуске на тех же данных.
        Включите «Живой прогон» или «Перемешать данные» в карточке кейса — и каждый запрос уйдёт в Gemini заново.</div>`
    : `<div class="box note live"><b>Живой обмен</b>${s.live} запросов ушли в ${esc(s.models.join(", ") || "модель")} в реальном времени${s.keys.length ? ` (ключи пула: ${s.keys.map((k) => "№" + k).join(", ")})` : ""}${s.cached ? `, ещё ${s.cached} — из кэша` : ""}.</div>`;
  return `<div class="kpis">
      <div class="kpi acc"><div class="v">${s.live}</div><div class="l">живых запросов к модели</div></div>
      <div class="kpi"><div class="v">${s.cached}</div><div class="l">воспроизведено из кэша</div></div>
      <div class="kpi"><div class="v">${fmt(s.tin)}</div><div class="l">токенов отправлено</div></div>
      <div class="kpi"><div class="v">${fmt(s.tout)}</div><div class="l">токенов получено</div></div>
      <div class="kpi"><div class="v">${s.live ? (s.ms / 1000).toFixed(1) + " с" : "—"}</div><div class="l">среднее время ответа</div></div>
      <div class="kpi warn"><div class="v">${s.retries}</div><div class="l">отказов API (лимиты, смена ключа)</div></div></div>
    ${intro}
    <p class="muted bb-intro">Ниже — сырой обмен с моделью по каждому запросу: что ИИ получил (задачу или результаты инструментов) и что ответил —
      текст и вызовы функций ровно в том виде, в каком их вернул API. Следующий шаг выбирает модель, а не заранее прописанный сценарий:
      какой инструмент вызвать, с какими параметрами и зачем (поле <code>rationale</code>).</p>
    <div class="calls">${calls.map(callCard).join("") || '<div class="muted">Обращений к модели нет.</div>'}</div>`;
}
function callCard(e, i) {
  const d = e.data;
  const fns = (d.response?.function_calls || []).map((f) => f.name);
  const head = `<span class="cn">${i + 1}</span><span class="crole">${esc(d.role)}</span><span class="mono">${esc(d.model || "")}</span>
    ${d.key ? `<span class="mono muted">ключ №${d.key}</span>` : ""}
    ${d.cached ? '<span class="cache-tag">кэш</span>' : d.error ? '<span class="st rejected">ошибка</span>'
      : `<span class="mono">${(d.ms / 1000).toFixed(1)} с · ${fmt(d.tokens_in)}→${fmt(d.tokens_out)}</span>`}
    <span class="cfn">${fns.length ? fns.map(esc).join(", ") : d.response?.text ? "ответ текстом" : ""}</span>`;
  const sys = d.system ? `<details class="sub"><summary>Системная инструкция сессии${d.tools?.length ? ` и ${d.tools.length} инструментов` : ""}</summary>
      <pre>${esc(d.system)}</pre>${d.tools?.length ? `<div class="muted">Инструменты: ${d.tools.map(esc).join(", ")}</div>` : ""}</details>` : "";
  const req = (d.request || []).map((x) => x.kind === "task"
    ? `<div class="io-h">Задача</div><pre>${esc(x.text)}</pre>`
    : `<div class="io-h">Результат инструмента <b>${esc(x.name)}</b></div><pre>${esc(prettyJson(x.result))}</pre>`).join("");
  const resp = (d.response?.text ? `<div class="io-h">Текст</div><pre>${esc(d.response.text)}</pre>` : "")
    + (fns.length ? `<div class="io-h">Вызовы функций</div><pre>${esc(JSON.stringify(d.response.function_calls, null, 2))}</pre>` : "")
    + (d.error ? `<div class="io-h">Ошибка</div><pre>${esc(d.error)}</pre>` : "")
    + ((d.retries || []).length ? `<div class="muted">До успешного ответа: ${d.retries.map(esc).join("; ")}</div>` : "");
  return `<details class="call${d.cached ? " cached" : ""}"><summary>${head}</summary><div class="call-body">${sys}
    <div class="io-grid"><div><h4>Модель получила</h4>${req || '<span class="muted">—</span>'}<div class="muted">Весь контекст диалога: ${fmt(d.context_chars)} символов</div></div>
    <div><h4>Модель ответила</h4>${resp || '<span class="muted">—</span>'}</div></div></div></details>`;
}

function viewCompare(r) {
  const cp = r.comparison;
  if (!cp) {
    return `<div class="box lead"><h3>ИИ против правил</h3><p>Тот же кейс на тех же данных${r.inputs?.variant ? ` (вариант №${r.inputs.variant})` : ""}
      будет прогнан без ИИ: только экстракторы и детерминированные правила самопроверки. Затем результаты сопоставляются —
      видно, какие решения принял именно ИИ-агент, а какие дали бы и правила.</p>
      <button class="btn primary" id="btn-compare">Прогнать без ИИ и сравнить</button><span class="muted" id="cmp-status" style="margin-left:10px"></span></div>`;
  }
  const sec = (title, items, fn, empty) => `<div class="box"><h3>${title}</h3>${items.length ? items.map(fn).join("") : `<div class="muted">${empty}</div>`}</div>`;
  const H = { answered: "подтверждена", ruled_out: "отброшена", undetermined: "не определена", open: "открыта" };
  return `<table class="tbl cmp"><thead><tr><th>Показатель</th><th>Только правила</th><th>ИИ-агент</th></tr></thead><tbody>
      ${cp.metrics.map(([k, a, b]) => `<tr><td>${esc(k)}</td><td class="mono">${esc(a)}</td><td class="mono ai">${esc(b)}</td></tr>`).join("")}
      <tr><td>Время прогона</td><td class="mono">${cp.rules_duration_s ?? "—"} с</td><td class="mono ai">${cp.ai_duration_s ?? "—"} с</td></tr></tbody></table>
    <div class="grid-2">
      <div>
        ${sec("Выводы, которых нет у правил", cp.ai_new, (f) => `<div class="cmp-item"><span class="ref" data-fid="${f.id}">${f.id}</span> <span class="sev ${f.severity}">${SEV_RU[f.severity]}</span> <b>${esc(f.title)}</b>
          <div class="muted">${esc(f.description)}</div><div class="mono muted">связал ${f.leads} зацепок экстракторов · ${f.evidence} ссылок на улики</div></div>`,
          "ИИ не сформулировал новых выводов сверх сигналов правил.")}
        ${sec("ИИ снял то, что правила считали уликой", cp.ai_dismissed, (f) => `<div class="cmp-item"><span class="ref" data-fid="${f.id}">${f.id}</span> <s>${esc(f.title)}</s><div class="crit-note reject"><b>ИИ</b> — ${esc(f.reason)}</div></div>`,
          "Расхождений нет: шум, найденный правилами, ИИ тоже снял.")}
        ${cp.ai_restored.length ? sec("ИИ вернул то, что правила сняли", cp.ai_restored, (f) => `<div class="cmp-item"><span class="ref" data-fid="${f.id}">${f.id}</span> ${esc(f.title)}<div class="muted">правило: ${esc(f.rules_reason)}</div></div>`, "") : ""}
      </div>
      <div>
        ${sec("Собственные вопросы следствия от ИИ", cp.ai_questions, (q) => `<div class="cmp-item"><b>${esc(q.id)}</b> ${esc(q.question)}<div class="muted">${H[q.status] || q.status}${q.reason ? " — " + esc(q.reason) : ""}</div></div>`,
          "ИИ-планировщик не добавил вопросов.")}
        ${sec("Решения по вопросам следствия разошлись", cp.hyp_diff, (h) => `<div class="cmp-item"><b>${esc(h.id)}</b> ${esc(h.question)}<div>правила: ${H[h.rules] || h.rules} → ИИ: <b>${H[h.ai] || h.ai}</b></div><div class="muted">${linkify(esc(h.reason))}</div></div>`,
          "Выводы по базовым вопросам совпали.")}
        ${sec("Вердикты ИИ-критика («адвокат дьявола»)", cp.critic, (c) => `<div class="cmp-item"><span class="ref" data-fid="${c.id}">${c.id}</span> ${esc(c.title)}<div class="crit-note ${c.verdict}"><b>${verdictRu(c.verdict)}</b> — ${esc(c.reason)}</div></div>`,
          "Критик не менял оценки.")}
      </div></div>
    ${cp.folded.length ? `<div class="box"><h3>Сигналы правил, которые ИИ не вынес отдельно (${cp.folded.length})</h3><div class="muted" style="margin-bottom:6px">Вошли в сводные выводы агента или признаны несущественными.</div>
      <div class="tags">${cp.folded.map((f) => `<span>${esc(f.title)}</span>`).join("")}</div></div>` : ""}`;
}
function bindCompare(r) {
  const b = $("#btn-compare");
  if (!b) return;
  b.addEventListener("click", async () => {
    b.disabled = true;
    $("#cmp-status").textContent = "идёт прогон того же кейса без ИИ…";
    const resp = await fetch(`/api/cases/${cur().caseId}/compare`, { method: "POST" });
    if (!resp.ok) { b.disabled = false; $("#cmp-status").textContent = ""; return alertErr(resp); }
    r.comparison = await resp.json();
    renderRight();
  });
}
async function previewCaseFile(name) {
  const c = cur();
  const resp = await fetch(`/api/cases/${c.caseId}/files/${encodeURIComponent(name)}`);
  if (!resp.ok) return alertErr(resp);
  const v = c.result?.inputs?.variant;
  openDialog(`<h3>${esc(name)} <span class="muted" style="font-size:12px">данные дела ${esc(c.caseId)}${v ? ` · вариант №${v}` : ""}</span></h3><pre>${esc(await resp.text())}</pre>`);
}

const VIEWS = {
  common: { agent: viewAgent, blackbox: viewBlackbox, compare: viewCompare, findings: viewFindings, rejected: viewRejected, hypotheses: viewHypotheses, audit: viewAudit, report: viewReport },
  forensics: { overview: fOverview, timeline: fTimeline, iocs: fIocs, graph: fGraph },
  crypto: { overview: cOverview, graph: cGraph, requests: cRequests },
};

document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-copy]");
  if (b) { const q = cur()?.result?.requests?.[+b.dataset.copy]; if (q) navigator.clipboard?.writeText(q.text); b.textContent = "Скопировано ✓"; }
  const cf = e.target.closest("[data-cfile]");
  if (cf) previewCaseFile(cf.dataset.cfile);
  if (e.target.id === "ioc-copy") { navigator.clipboard?.writeText(cur().result.iocs.map((i) => i.value).join("\n")); e.target.textContent = "Скопировано ✓"; }
});

/* ------------------------------------------------------------------ dialogs / helpers */
function openDialog(html) {
  $("#dlg-body").innerHTML = html;
  bindRefs($("#dlg-body"));
  $("#dlg").showModal();
}
function showAudit(tc) {
  const r = cur()?.result;
  const a = r?.audit?.find((x) => x.tool_call_id === tc) || cur()?.events.find((e) => e.data?.tool_call_id === tc)?.data;
  if (!a) return;
  const used = r ? [...r.findings, ...r.rejected].filter((f) => f.evidence_refs.includes(tc)).map((f) => f.id) : [];
  openDialog(`<h3>${esc(tc)} · ${esc(a.tool)}</h3><div class="kv"><div>Фаза</div><div>${esc(a.phase || "")}</div><div>Статус</div><div>${esc(a.status || "")}</div>
    <div>Результат</div><div>${esc(a.summary || a.error || "")}</div><div>Хэш вывода (BLAKE2b)</div><div class="mono">${esc(a.output_hash || "")}</div>
    <div>Длительность</div><div>${a.duration_ms ?? ""} мс</div><div>Цитируется находками</div><div>${used.map((x) => `<span class="ref" data-fid="${x}">${x}</span>`).join(" ") || "—"}</div></div>
    <h4>Параметры</h4><pre>${esc(JSON.stringify(a.params, null, 2))}</pre>`);
}
function gotoFinding(fid) {
  const r = cur()?.result;
  if (!r) return;
  if ($("#dlg").open) $("#dlg").close();
  state.tab = r.rejected.find((f) => f.id === fid) ? "rejected" : "findings";
  renderRight();
  const el = $("#card-" + fid);
  if (el) { el.scrollIntoView({ behavior: "smooth", block: "center" }); el.style.outline = "2px solid var(--accent)"; setTimeout(() => (el.style.outline = ""), 1600); }
}
async function showHistory() {
  const list = await (await fetch("/api/cases")).json();
  openDialog(`<h3>История расследований</h3><table class="tbl hist-list"><thead><tr><th>ID</th><th>Режим</th><th>Название</th><th>Статус</th><th>Создан</th></tr></thead><tbody>
    ${list.map((c) => `<tr><td class="mono"><a data-open="${esc(c.id)}" data-mode="${c.mode}">${esc(c.id)}</a></td><td>${c.mode === "forensics" ? "Режим 1" : "Режим 2"}</td><td>${esc(c.title)}</td>
      <td>${esc(c.status)}</td><td>${new Date(c.created_at * 1000).toLocaleString("ru-RU")}</td></tr>`).join("")}</tbody></table>`);
  $$("[data-open]").forEach((a) => a.addEventListener("click", async () => {
    $("#dlg").close();
    setMode(a.dataset.mode);
    state.byMode[a.dataset.mode] = { caseId: a.dataset.open, events: [], live: { findings: {}, hyp: {} }, t0: Date.now(), status: "running" };
    await loadCase(a.dataset.open, a.dataset.mode);
  }));
}
function printReport() {
  const r = cur()?.result;
  if (!r) return;
  $("#print-root").innerHTML = `<div class="md">${md(r.report_md)}</div>`;
  window.print();
}

/* ------------------------------------------------------------------ mini markdown */
function inline(s) {
  return esc(s).replace(/`([^`]+)`/g, "<code>$1</code>").replace(/\*\*([^*]+)\*\*/g, "<b>$1</b>").replace(/(^|[\s(])_([^_]+)_(?=[\s).,;:]|$)/g, "$1<i>$2</i>");
}
function md(src) {
  const lines = src.split("\n");
  let html = "", i = 0;
  while (i < lines.length) {
    const l = lines[i];
    if (/^\s*$/.test(l)) { i++; continue; }
    let m;
    if ((m = l.match(/^(#{1,4})\s+(.*)$/))) { html += `<h${m[1].length}>${inline(m[2])}</h${m[1].length}>`; i++; continue; }
    if (/^---+\s*$/.test(l)) { html += "<hr>"; i++; continue; }
    if (l.startsWith("|")) {
      const rows = [];
      while (i < lines.length && lines[i].startsWith("|")) rows.push(lines[i++]);
      const cells = (r) => r.replace(/^\||\|$/g, "").split(/(?<!\\)\|/).map((c) => inline(c.trim().replace(/\\\|/g, "|")));
      const body = rows.filter((r, k) => k !== 1 || !/^\|[\s:|-]+\|$/.test(r));
      html += `<table><thead><tr>${cells(body[0]).map((c) => `<th>${c}</th>`).join("")}</tr></thead><tbody>${body.slice(1).map((r) => `<tr>${cells(r).map((c) => `<td>${c}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
      continue;
    }
    if (l.startsWith(">")) {
      const q = [];
      while (i < lines.length && lines[i].startsWith(">")) q.push(lines[i++].replace(/^>\s?/, ""));
      html += `<blockquote>${inline(q.join(" "))}</blockquote>`;
      continue;
    }
    if (/^\s*([-*]|\d+\.)\s+/.test(l)) {
      const ordered = /^\s*\d+\./.test(l);
      const items = [];
      while (i < lines.length && /^\s*([-*]|\d+\.)\s+/.test(lines[i])) items.push(lines[i++].replace(/^\s*([-*]|\d+\.)\s+/, ""));
      html += `<${ordered ? "ol" : "ul"}>${items.map((x) => `<li>${inline(x)}</li>`).join("")}</${ordered ? "ol" : "ul"}>`;
      continue;
    }
    const p = [lines[i++].replace(/\s{2}$/, "<br>")];
    while (i < lines.length && lines[i].trim() && !/^(#|\||>|---|\s*([-*]|\d+\.)\s)/.test(lines[i])) p.push(lines[i++].replace(/\s{2}$/, "<br>"));
    html += `<p>${p.map((x) => (x.endsWith("<br>") ? inline(x.slice(0, -4)) + "<br>" : inline(x))).join(" ")}</p>`;
  }
  return html;
}

init();
