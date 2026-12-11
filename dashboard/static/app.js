"use strict";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const fmt = (n) => (n == null ? "—" : Number(n).toLocaleString("ru-RU"));

const MONTHS = ["янв.", "февр.", "мар.", "апр.", "мая", "июн.", "июл.", "авг.", "сент.", "окт.", "нояб.", "дек."];
const CAT_COLORS = { logon: "--logon", failure: "--failure", lockout: "--lockout", changes: "--changes", admin: "--admin" };

const state = { period: "7d", type: "", dc: "", q: "", day: "", hour: "", tab: "overview" };
const logs = new Map(); // элемент журнала -> {page, items}

function params(extra = {}) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries({ ...state, ...extra })) if (v && k !== "tab") p.set(k, v);
  return p.toString();
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) throw new Error(`${r.status} ${path}`);
  return r.json();
}

function shortTime(iso) {
  const [d, t] = iso.split("T");
  const [, m, day] = d.split("-");
  return `${day}.${m}, ${t.slice(0, 5)}`;
}

function longTime(iso) {
  const [d, t] = iso.split("T");
  const [y, m, day] = d.split("-");
  return `${day}.${m}.${y}, ${t}`;
}

function dayLabel(key) {
  const [, m, d] = key.split("-");
  return `${+d} ${MONTHS[+m - 1]}`;
}

/* ---------- Сводка ---------- */

const KPI = {
  logon: (k) => ({ label: "Успешные входы", value: k.logon, note: "Авторизации · 4624", color: "--logon", type: "logon" }),
  failure: (k) => ({ label: "Ошибки входа", value: k.failure, note: "Event ID 4625", color: "--failure", type: "failure" }),
  lockout: (k) => ({ label: "Блокировки", value: k.lockout, note: "Event ID 4740", color: "--lockout", type: "lockout" }),
  attention: (k) => ({ label: "Высокий / критический", value: k.attention,
    note: k.critical ? `Критических: ${k.critical}` : "Требуют внимания", color: "--err", type: "attention" }),
  changes: (k) => ({ label: "Изменения AD", value: k.changes, note: "4720 · 4726 · 4728 · 5136…", color: "--changes", type: "changes" }),
  admin: (k) => ({ label: "Администраторы", value: k.admin, note: "4672 · 4719 · 1102", color: "--admin", type: "admin" }),
  users: (k) => ({ label: "Пользователи AD", value: k.users_total,
    note: k.users_total == null ? "нет данных" : `отключено ${fmt(k.users_disabled)} · заблокировано ${fmt(k.users_locked)}`,
    color: "--muted" }),
  locked: (k) => ({ label: "Заблокировано сейчас", value: k.users_locked, note: "по данным AD", color: "--lockout" }),
  dcs: (k) => ({ label: "Контроллеры домена", value: `${k.dcs_online}/${k.dcs_total}`, note: "в норме / всего",
    color: k.dcs_online === k.dcs_total ? "--ok" : "--err", tab: "infra" }),
};

function renderKpis(el, keys, k) {
  el.innerHTML = keys.map((key) => {
    const c = KPI[key](k);
    const active = c.type && state.type === c.type ? " active" : "";
    const attrs = c.type ? `data-type="${c.type}"` : c.tab ? `data-goto="${c.tab}"` : "";
    return `<button class="kpi${active}${attrs ? "" : " static"}" ${attrs}>
      <div class="label">${esc(c.label)}</div>
      <div class="value">${esc(typeof c.value === "number" ? fmt(c.value) : c.value ?? "—")}</div>
      <div class="note" style="color:var(${c.color})"><i class="dot"></i>${esc(c.note)}</div>
    </button>`;
  }).join("");
}

function renderActivity(a) {
  const el = $("#activity");
  const max = Math.max(1, ...a.items.map((i) => i.total));
  el.classList.toggle("dense", a.items.length > 14);
  $("#activity-sub").textContent = a.hourly ? "Количество событий по часам" : "Количество событий по дням";
  el.innerHTML = a.items.map((i) => {
    const day = a.hourly ? i.key.slice(0, 10) : i.key;
    const hour = a.hourly ? String(+i.key.slice(11, 13)) : "";
    const active = state.day === day && state.hour === hour;
    const dim = state.day && !active;
    const label = a.hourly ? `${i.key.slice(11, 13)}:00` : dayLabel(i.key);
    const h = (i.total / max) * 100;
    const att = i.total ? (i.attention / i.total) * 100 : 0;
    return `<button class="bar${active ? " active" : ""}${dim ? " dim" : ""}" data-day="${day}" data-hour="${hour}"
        title="${esc(label)}: ${i.total} событий, требуют внимания: ${i.attention}">
      <span class="num">${i.total}</span>
      <span class="col" style="height:calc(${h}% - 40px)"><span class="att" style="height:${att}%"></span></span>
      <span class="lbl">${esc(label)}</span>
    </button>`;
  }).join("");
}

function hbars(el, items, { color, onClickAttr, empty = "Нет данных за период" }) {
  if (!items.length) { el.innerHTML = `<div class="empty">${empty}</div>`; return; }
  const max = Math.max(1, ...items.map((i) => i.count));
  el.innerHTML = items.map((i) => `
    <button class="hbar" ${onClickAttr(i)}>
      <div class="row"><span>${esc(i.label ?? i.name)}</span><span>${fmt(i.count)}</span></div>
      <div class="track"><div class="fill" style="width:${(i.count / max) * 100}%;background:var(${i.color ?? color})"></div></div>
    </button>`).join("");
}

async function loadSummary() {
  const s = await api(`/api/summary?${params()}`);
  const k = s.kpi;
  renderKpis($("#kpis"), ["logon", "failure", "lockout", "attention", "changes", "admin", "users", "dcs"], k);
  renderKpis($("#kpis-it"), ["failure", "lockout", "locked", "users"], k);
  renderActivity(s.activity);
  hbars($("#structure"), s.structure.map((i) => ({ ...i, color: CAT_COLORS[i.key] })),
    { onClickAttr: (i) => `data-type="${i.key}"` });
  const userAttr = (i) => `data-user="${esc(i.name)}"`;
  const qAttr = (i) => `data-q="${esc(i.name)}"`;
  hbars($("#top-failures"), s.top_failures, { color: "--failure", onClickAttr: userAttr });
  hbars($("#top-sources"), s.top_sources, { color: "--failure", onClickAttr: qAttr });
  hbars($("#top-sources-sec"), s.top_sources, { color: "--changes", onClickAttr: qAttr });
  hbars($("#top-admins"), s.top_admins, { color: "--admin", onClickAttr: userAttr, empty: "Изменений за период нет" });
  $("#inv-users").innerHTML = s.top_failures.map((i) => `<option value="${esc(i.name)}">`).join("");
}

/* ---------- Подозрительная активность ---------- */

async function loadFindings() {
  const items = await api(`/api/findings?${params({ type: "" })}`);
  const html = items.length ? items.map((f) => {
    const attr = f.event ? `data-event="${f.event}"` : f.user ? `data-user="${esc(f.user)}"` : `data-q="${esc(f.q)}"`;
    return `<button class="finding ${f.severity}" ${attr}>
      <div class="f-head"><span class="f-title">${esc(f.title)}</span>
        <span class="sev sev-${f.severity}">${esc(f.severity_label)}</span></div>
      <div class="f-text">${esc(f.text)}</div>
      <div class="f-time">${esc(longTime(f.time))}</div>
    </button>`;
  }).join("") : `<div class="empty">Подозрительной активности за период не найдено</div>`;
  $$("[data-findings]").forEach((el) => (el.innerHTML = html));
}

/* ---------- Журнал ---------- */

function logRow(e, compact = false) {
  const who = e.user || e.actor || "—";
  return `<button class="log-row" data-event="${e.id}">
    <span class="time">${esc(compact ? e.time.slice(11, 16) : shortTime(e.time))}</span>
    <span class="id">${e.event_id}</span>
    <span><div class="who">${esc(who)}</div><div class="what">${esc(e.title)}</div></span>
    ${compact ? "" : `<span class="dc"><span class="sev sev-${e.severity}" title="${esc(e.severity_label)}"><i class="dot"></i></span>${esc(e.dc)}</span>`}
  </button>`;
}

async function loadLog(el, more = false) {
  const st = logs.get(el) ?? { page: 0, items: [] };
  const page = more ? st.page + 1 : 1;
  const preset = el.dataset.preset;
  const data = await api(`/api/events?${params({ page, size: 15, ...(preset ? { type: preset } : {}) })}`);
  st.page = page;
  st.items = more ? st.items.concat(data.items) : data.items;
  logs.set(el, st);
  const head = `<div class="log-row log-head"><span>Время</span><span>ID</span><span>Пользователь / событие</span><span class="dc">DC</span></div>`;
  $("[data-log-body]", el).innerHTML = st.items.length ? head + st.items.map((e) => logRow(e)).join("")
    : `<div class="empty" style="padding:16px 20px">Событий не найдено</div>`;
  $("[data-log-count]", el).textContent = `${fmt(data.total)} событий`;
  $("[data-log-shown]", el).textContent = `Показано ${fmt(st.items.length)} из ${fmt(data.total)} событий.`;
  $("[data-log-more]", el).hidden = st.items.length >= data.total;
}

function loadVisibleLogs() {
  return Promise.all($$(`.tab[data-tab="${state.tab}"] [data-log]`).map((el) => loadLog(el)));
}

/* ---------- Карточка события ---------- */

async function openEvent(id) {
  const e = await api(`/api/events/${id}`);
  const rows = [
    ["Дата и время", longTime(e.time)],
    ["Event ID", e.event_id],
    ["Категория", e.category_label],
    ["Учётная запись", e.user && `<button class="link" data-user="${esc(e.user)}">${esc(e.user)}</button>`, true],
    ["Кто выполнил", e.actor && `<button class="link" data-user="${esc(e.actor)}">${esc(e.actor)}</button>`, true],
    ["Группа / атрибут", e.target],
    ["Компьютер", e.computer],
    ["IP-адрес", e.ip && `<button class="link" data-q="${esc(e.ip)}">${esc(e.ip)}</button>`, true],
    ["Контроллер домена", e.dc],
    ["Подробности", e.details],
  ].filter(([, v]) => v !== "" && v != null);
  $("#drawer-body").innerHTML = `
    <h2>Карточка события</h2>
    <div class="ev-title"><h3>${esc(e.title)}</h3>
      <span class="sev sev-badge sev-${e.severity}">${esc(e.severity_label)}</span></div>
    <div class="kv">${rows.map(([k, v, raw]) => `<div>${esc(k)}</div><div>${raw ? v : esc(v)}</div>`).join("")}</div>
    <div class="reco"><b>Рекомендация</b>${esc(e.recommendation)}</div>
    ${e.context?.length ? `<h2>Рядом по времени (±30 мин)</h2>
      <div class="mini-log">${e.context.map((c) => logRow(c, true)).join("")}</div>` : ""}`;
  $("#drawer").hidden = false;
  $(".drawer-panel").scrollTop = 0;
}

function closeDrawer() { $("#drawer").hidden = true; }

$("#btn-about").addEventListener("click", () => {
  $("#drawer-body").replaceChildren($("#about-tpl").content.cloneNode(true));
  $("#drawer").hidden = false;
});

/* ---------- Расследование ---------- */

async function openUser(user) {
  closeDrawer();
  switchTab("investigate");
  $("#inv-user").value = user;
  const r = await api(`/api/users/${encodeURIComponent(user)}?${params({ type: "", q: "" })}`);
  const tile = (label, value, color) => `<div class="kpi static"><div class="label">${label}</div>
    <div class="value" style="color:var(${color})">${esc(value)}</div></div>`;
  const list = (items, color, attr) => {
    const box = document.createElement("div");
    hbars(box, items, { color, onClickAttr: attr ?? (() => ""), empty: "Нет" });
    return box.innerHTML;
  };
  $("#inv-result").innerHTML = !r.total ? `<section class="card"><div class="empty">
      По пользователю «${esc(user)}» событий за период нет. Проверьте логин или увеличьте период.</div></section>` : `
    <section class="kpis">
      ${tile("Успешные входы", fmt(r.logons), "--logon")}
      ${tile("Ошибки входа", fmt(r.failures), "--failure")}
      ${tile("Блокировки", fmt(r.lockouts), "--lockout")}
      ${tile("Последний вход", r.last_logon ? shortTime(r.last_logon) : "—", "--text").replace('class="value"', 'class="value" style="font-size:26px"')}
    </section>
    ${r.probable_cause ? `<section class="inv-cause"><b>Предполагаемый источник проблемы</b>${esc(r.probable_cause)}
      ${r.first_lockout ? `<div class="muted" style="margin-top:6px">Блокировки: с ${esc(longTime(r.first_lockout))} по ${esc(longTime(r.last_lockout))}</div>` : ""}
    </section>` : ""}
    <div class="grid-3">
      <section class="card"><h2>Источники блокировок</h2><p class="sub">Компьютер, с которого пришёл запрос</p>
        ${list(r.lockout_sources, "--lockout", (i) => `data-q="${esc(i.name)}"`)}</section>
      <section class="card"><h2>Источники ошибок входа</h2><p class="sub">Компьютер или IP</p>
        ${list(r.failure_sources, "--failure", (i) => `data-q="${esc(i.name)}"`)}</section>
      <section class="card"><h2>Причины и контроллеры</h2><p class="sub">Почему отказано и какой DC зарегистрировал</p>
        ${list(r.failure_reasons, "--changes")}<div style="height:14px"></div>${list(r.dcs, "--admin")}</section>
    </div>
    <section class="card">
      <div class="card-head"><div><h2>История активности</h2><p class="sub">${esc(user)} · последние события</p></div>
        <span class="count">${fmt(r.total)} событий</span></div>
      <div class="log">${r.timeline.map((e) => logRow(e)).join("")}</div>
    </section>`;
}

/* ---------- Инфраструктура ---------- */

let dcOptionsFilled = false;

async function loadInfra() {
  const r = await api("/api/infrastructure");
  const label = { ok: "в норме", warn: "есть предупреждения", error: "есть ошибки" };
  $("#dc-chips").innerHTML = r.dcs.map((d) => `
    <button class="chip${state.dc === d.name ? " active" : ""}" data-dc="${esc(d.name)}" title="${esc(label[d.state])}">
      ${esc(d.name)} <i class="dot ${d.state}"></i></button>`).join("");
  if (!dcOptionsFilled && r.dcs.length) {
    $("#f-dc").insertAdjacentHTML("beforeend", r.dcs.map((d) => `<option>${esc(d.name)}</option>`).join(""));
    dcOptionsFilled = true;
  }
  $("#infra").innerHTML = r.dcs.length ? r.dcs.map((d) => `
    <section class="card dc-card">
      <div class="dc-head"><h2>${esc(d.name)}</h2><span class="state ${d.state}"><i class="dot"></i>${label[d.state]}</span></div>
      <div class="muted">${esc(d.host)}</div>
      <div class="checks">${d.checks.map((c) => `<div class="check"><i class="dot state ${c.state}"></i>
        <span>${esc(c.name)}</span><span class="t">${esc(c.text)}</span></div>`).join("")}</div>
      <div class="dc-meta">Опрос: ${d.last_poll ? esc(longTime(d.last_poll)) : "—"}
        ${d.last_event ? ` · последнее событие: ${esc(longTime(d.last_event))}` : ""}
        ${d.uptime_hours != null ? ` · работает ${Math.round(d.uptime_hours / 24)} дн.` : ""}</div>
    </section>`).join("") : `<section class="card"><div class="empty">Данных о контроллерах пока нет — идёт первый опрос.</div></section>`;
  const last = $("#last-update");
  if (last) {
    const polls = r.dcs.map((d) => d.last_poll).filter(Boolean).sort();
    last.textContent = r.collecting ? "идёт сбор событий…" :
      polls.length ? `обновлено ${longTime(polls.at(-1))}` : "ожидание первого опроса";
  }
}

/* ---------- Фильтры и навигация ---------- */

function renderActiveFilters() {
  const pills = [];
  if (state.day) {
    const t = state.hour !== "" ? ` ${state.hour.padStart(2, "0")}:00` : "";
    pills.push(["day", `День: ${dayLabel(state.day)}${t}`]);
  }
  if (state.dc) pills.push(["dc", `DC: ${state.dc}`]);
  $("#active-filters").innerHTML = pills.map(([k, l]) =>
    `<span class="pill">${esc(l)}<button data-clear="${k}" aria-label="Сбросить">✕</button></span>`).join("");
  $("#btn-export").href = `/api/export.xlsx?${params()}`;
}

function switchTab(tab) {
  state.tab = tab;
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  $$(".tab").forEach((t) => (t.hidden = t.dataset.tab !== tab));
  $("#filters").hidden = tab === "infra";
  if (tab === "infra") loadInfra();
  else loadVisibleLogs();
}

function setFilter(changes) {
  Object.assign(state, changes);
  $("#f-period").value = state.period;
  $("#f-type").value = state.type;
  $("#f-dc").value = state.dc;
  $("#f-q").value = state.q;
  reload();
}

let reloading = null;
async function reload() {
  renderActiveFilters();
  const user = state.tab === "investigate" && $("#inv-user").value.trim();
  const jobs = [loadSummary(), loadFindings(), loadVisibleLogs(), loadInfra()];
  if (user) jobs.push(openUser(user));
  reloading = Promise.allSettled(jobs);
  const results = await reloading;
  results.filter((r) => r.status === "rejected").forEach((r) => console.error(r.reason));
}

document.addEventListener("click", (ev) => {
  const t = ev.target.closest("button, a");
  if (!t) return;
  const d = t.dataset;
  if (d.tab) return switchTab(d.tab);
  if (d.close !== undefined) return closeDrawer();
  if (d.event) return openEvent(d.event);
  if (d.user) return openUser(d.user);
  if (d.goto) return switchTab(d.goto);
  if (d.q) { closeDrawer(); switchTab("overview"); return setFilter({ q: d.q, type: "", day: "", hour: "" }); }
  if (d.type !== undefined && t.classList.contains("kpi") || t.classList.contains("hbar") && d.type) {
    return setFilter({ type: state.type === d.type ? "" : d.type });
  }
  if (d.day) {
    const same = state.day === d.day && state.hour === d.hour;
    return setFilter(same ? { day: "", hour: "" } : { day: d.day, hour: d.hour });
  }
  if (d.dc !== undefined && t.classList.contains("chip")) return setFilter({ dc: state.dc === d.dc ? "" : d.dc });
  if (d.clear) return setFilter(d.clear === "day" ? { day: "", hour: "" } : { [d.clear]: "" });
  if (d.logMore !== undefined) return loadLog(t.closest("[data-log]"), true);
});

$("#f-period").addEventListener("change", (e) => setFilter({ period: e.target.value, day: "", hour: "" }));
$("#f-type").addEventListener("change", (e) => setFilter({ type: e.target.value }));
$("#f-dc").addEventListener("change", (e) => setFilter({ dc: e.target.value }));
let qTimer;
$("#f-q").addEventListener("input", (e) => {
  clearTimeout(qTimer);
  qTimer = setTimeout(() => setFilter({ q: e.target.value.trim() }), 350);
});
$("#inv-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const u = $("#inv-user").value.trim();
  if (u) openUser(u);
});
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });

$("#btn-refresh").addEventListener("click", async (e) => {
  const btn = e.currentTarget;
  btn.disabled = true;
  try {
    await api("/api/refresh", { method: "POST" });
    if (!window.DEMO) await new Promise((r) => setTimeout(r, 3000));
    await reload();
  } finally {
    btn.disabled = false;
  }
});

// Ссылки вида #infra или #user=smirnova.e открывают нужную вкладку
const hash = decodeURIComponent(location.hash.slice(1));
if (hash.startsWith("user=")) {
  $("#inv-user").value = hash.slice(5);
  switchTab("investigate");
} else if ($(`#tabs button[data-tab="${CSS.escape(hash)}"]`)) switchTab(hash);

reload();
setInterval(() => { if ($("#drawer").hidden) reload(); }, 60000);
