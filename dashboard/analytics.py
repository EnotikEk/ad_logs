"""Выборки и расчёты для дашборда: фильтры, показатели, графики, расследования."""
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta

import config
import db
import events

PERIODS = {"24h": 24, "7d": 24 * 7, "30d": 24 * 30, "90d": 24 * 90}


def build_filter(args) -> tuple[str, list, datetime, datetime]:
    """
    Собирает WHERE по параметрам запроса:
    period, type (категория | 'attention' | номер события), q (поиск), dc, day (ГГГГ-ММ-ДД), hour.
    """
    now = datetime.now()
    hours = PERIODS.get(args.get("period", "7d"), 168)
    since = now - timedelta(hours=hours)
    if hours > 48:  # периоды в днях считаем целыми сутками, включая сегодня
        since = (since + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    until = now
    if args.get("day"):
        since = datetime.fromisoformat(args["day"])
        until = since + timedelta(days=1)
        if args.get("hour"):
            since = since + timedelta(hours=int(args["hour"]))
            until = since + timedelta(hours=1)

    where, params = ["time >= ?", "time < ?"], [since.isoformat(), until.isoformat()]
    kind = args.get("type", "")
    if kind in events.CATEGORIES:
        where.append("category = ?")
        params.append(kind)
    elif kind == "access":  # ошибки входа и блокировки вместе
        where.append("category IN ('failure', 'lockout')")
    elif kind == "attention":
        where.append("severity IN ('high', 'critical')")
    elif kind.isdigit():
        where.append("event_id = ?")
        params.append(int(kind))
    if args.get("dc"):
        where.append("dc = ?")
        params.append(args["dc"])
    if args.get("user"):
        where.append("(lower(user) = lower(?) OR lower(actor) = lower(?))")
        params += [args["user"], args["user"]]
    q = args.get("q", "").strip()
    if q:
        like = f"%{q.lower()}%"
        where.append("(lower(user) LIKE ? OR lower(actor) LIKE ? OR lower(target) LIKE ? "
                     "OR lower(computer) LIKE ? OR ip LIKE ? OR CAST(event_id AS TEXT) = ? "
                     "OR lower(title) LIKE ?)")
        params += [like, like, like, like, like, q, like]
    return " AND ".join(where), params, since, until


def summary(args) -> dict:
    where, params, since, until = build_filter(args)
    rows = db.query(f"SELECT category, severity, time, event_id FROM events WHERE {where}", params)

    by_cat = Counter(r["category"] for r in rows)
    attention = sum(r["severity"] in ("high", "critical") for r in rows)
    critical = sum(r["severity"] == "critical" for r in rows)

    # Активность: по часам для периода до 2 суток, иначе по дням
    hourly = (until - since) <= timedelta(hours=48)
    buckets, keys = {}, []
    cursor = since.replace(minute=0, second=0, microsecond=0)
    if not hourly:
        cursor = cursor.replace(hour=0)
    step = timedelta(hours=1) if hourly else timedelta(days=1)
    while cursor < until:
        key = cursor.strftime("%Y-%m-%dT%H") if hourly else cursor.strftime("%Y-%m-%d")
        keys.append(key)
        buckets[key] = Counter()
        cursor += step
    for r in rows:
        key = r["time"][:13] if hourly else r["time"][:10]
        if key in buckets:
            buckets[key][r["severity"] in ("high", "critical")] += 1
    activity = [{"key": k, "total": sum(buckets[k].values()), "attention": buckets[k][True]}
                for k in keys]

    users = _ad_users()
    statuses = db.dc_statuses()
    return {
        "kpi": {
            "logon": by_cat["logon"], "failure": by_cat["failure"], "lockout": by_cat["lockout"],
            "changes": by_cat["changes"], "admin": by_cat["admin"],
            "attention": attention, "critical": critical, "total": len(rows),
            "dcs_total": len(statuses) or len(config.DOMAIN_CONTROLLERS),
            "dcs_online": sum(1 for s in statuses if s["online"] and not s["error"]),
            **users,
        },
        "structure": [{"key": k, "label": v, "count": by_cat[k]} for k, v in events.CATEGORIES.items()],
        "activity": {"hourly": hourly, "items": activity},
        "top_failures": top(where, params, "failure", "user"),
        "top_sources": top(where, params, "failure", "COALESCE(NULLIF(ip, ''), computer)"),
        "top_admins": top(where, params, "changes", "actor"),
    }


def _ad_users() -> dict:
    for s in db.dc_statuses():
        health = json.loads(s["health"] or "{}")
        if "users_total" in health:
            return {k: health[k] for k in ("users_total", "users_disabled", "users_locked")}
    return {"users_total": None, "users_disabled": None, "users_locked": None}


def top(where: str, params: list, category: str, column: str, limit: int = 5) -> list[dict]:
    return db.query(
        f"SELECT {column} AS name, COUNT(*) AS count FROM events "
        f"WHERE {where} AND category = ? AND {column} <> '' "
        f"GROUP BY name ORDER BY count DESC LIMIT ?", [*params, category, limit])


def event_list(args) -> dict:
    where, params, *_ = build_filter(args)
    page = max(int(args.get("page", 1)), 1)
    size = min(int(args.get("size", 25)), 200)
    total = db.query(f"SELECT COUNT(*) AS n FROM events WHERE {where}", params)[0]["n"]
    items = db.query(f"SELECT * FROM events WHERE {where} ORDER BY time DESC, id DESC "
                     f"LIMIT ? OFFSET ?", [*params, size, (page - 1) * size])
    return {"total": total, "page": page, "size": size, "items": [decorate(e) for e in items]}


def all_events(args) -> list[dict]:
    where, params, *_ = build_filter(args)
    return [decorate(e) for e in db.query(f"SELECT * FROM events WHERE {where} ORDER BY time DESC", params)]


def decorate(e: dict) -> dict:
    e["severity_label"] = events.SEVERITY_LABELS[e["severity"]]
    e["category_label"] = events.CATEGORIES[e["category"]]
    return e


def event_detail(event_pk: int) -> dict | None:
    rows = db.query("SELECT * FROM events WHERE id = ?", [event_pk])
    if not rows:
        return None
    e = decorate(rows[0])
    e["recommendation"] = events.recommendation(e)
    # Контекст: соседние события того же пользователя ±30 минут
    if e["user"]:
        t = datetime.fromisoformat(e["time"])
        e["context"] = [decorate(r) for r in db.query(
            "SELECT * FROM events WHERE (user = ? OR actor = ?) AND time BETWEEN ? AND ? AND id <> ? "
            "ORDER BY time LIMIT 30",
            [e["user"], e["user"], (t - timedelta(minutes=30)).isoformat(),
             (t + timedelta(minutes=30)).isoformat(), event_pk])]
    return e


def findings(args) -> list[dict]:
    """Подозрительная активность за период: подбор паролей, перебор учёток, критичные изменения."""
    where, params, *_ = build_filter({**args, "type": ""})
    result = []
    failures = db.query(f"SELECT * FROM events WHERE {where} AND event_id = 4625 ORDER BY time", params)
    window = timedelta(minutes=config.BRUTEFORCE_WINDOW_MIN)

    # Подбор пароля: много ошибок одного пользователя в коротком окне
    by_user = defaultdict(list)
    for f in failures:
        by_user[f["user"]].append(f)
    for user, items in by_user.items():
        burst = _max_burst(items, window)
        if len(burst) >= config.BRUTEFORCE_THRESHOLD:
            sources = Counter(i["ip"] or i["computer"] or "неизвестно" for i in burst)
            result.append({
                "kind": "bruteforce", "severity": "critical" if events.is_admin_account(user) else "high",
                "title": f"Подбор пароля: {user}",
                "text": f"{len(burst)} ошибок входа за {config.BRUTEFORCE_WINDOW_MIN} мин, "
                        f"источник: {', '.join(s for s, _ in sources.most_common(3))}",
                "time": burst[0]["time"], "user": user,
            })

    # Перебор учётных записей: один источник, много разных пользователей
    by_src = defaultdict(list)
    for f in failures:
        if f["ip"]:
            by_src[f["ip"]].append(f)
    for src, items in by_src.items():
        names = {i["user"] for i in items}
        if len(names) >= 3:
            result.append({
                "kind": "spray", "severity": "high", "title": f"Перебор учётных записей с {src}",
                "text": f"Попытки входа под {len(names)} учётками: {', '.join(sorted(names)[:6])}",
                "time": items[0]["time"], "q": src,
            })

    # Повторяющиеся блокировки
    for r in db.query(f"SELECT user, COUNT(*) AS n, MIN(time) AS first, GROUP_CONCAT(DISTINCT computer) AS src "
                      f"FROM events WHERE {where} AND event_id = 4740 GROUP BY user HAVING n >= 2", params):
        result.append({
            "kind": "lockouts", "severity": "medium", "title": f"Повторные блокировки: {r['user']}",
            "text": f"{r['n']} блокировок, источник: {r['src'] or 'неизвестно'}",
            "time": r["first"], "user": r["user"],
        })

    # Критические события как есть
    for e in db.query(f"SELECT * FROM events WHERE {where} AND severity = 'critical' ORDER BY time DESC", params):
        who = e["actor"] or e["user"]
        text = f"Учётная запись: {who} · {e['dc']}"
        if e["event_id"] in (4728, 4732, 4756):
            text = f"{e['actor']} добавил {e['user']} в группу {e['target']}"
        result.append({"kind": "critical", "severity": "critical", "title": e["title"],
                       "text": text, "time": e["time"], "event": e["id"], "user": e["user"]})

    # Сначала самые важные, внутри уровня — самые свежие
    result.sort(key=lambda f: f["time"], reverse=True)
    result.sort(key=lambda f: events.SEVERITIES.index(f["severity"]), reverse=True)
    for f in result:
        f["severity_label"] = events.SEVERITY_LABELS[f["severity"]]
    return result


def _max_burst(items: list[dict], window: timedelta) -> list[dict]:
    times = [datetime.fromisoformat(i["time"]) for i in items]
    best, left = (0, 0), 0
    for right in range(len(items)):
        while times[right] - times[left] > window:
            left += 1
        if right - left + 1 > best[1] - best[0]:
            best = (left, right + 1)
    return items[best[0]:best[1]]


def investigate(user: str, args) -> dict:
    """Расследование по пользователю: блокировки, источники ошибок, контроллеры, история."""
    where, params, *_ = build_filter({**args, "type": "", "q": "", "user": user})
    rows = [decorate(r) for r in db.query(f"SELECT * FROM events WHERE {where} ORDER BY time DESC", params)]
    lockouts = [r for r in rows if r["event_id"] == 4740]
    failures = [r for r in rows if r["event_id"] == 4625]
    logons = [r for r in rows if r["event_id"] == 4624]

    sources = Counter()
    for r in failures:
        sources[r["computer"] or r["ip"] or "неизвестно"] += 1
    lock_sources = Counter(r["computer"] or "неизвестно" for r in lockouts)
    reasons = Counter(r["title"].removeprefix("Отказ во входе: ") for r in failures)

    probable = None
    if lock_sources:
        name, n = lock_sources.most_common(1)[0]
        probable = (f"Блокировки вызывает компьютер {name} ({n} из {len(lockouts)}). "
                    f"Вероятно, на нём сохранён старый пароль: подключённые диски, службы, "
                    f"запланированные задачи, почтовый клиент или телефон.")
    elif sources:
        name, n = sources.most_common(1)[0]
        probable = f"Больше всего ошибок входа с {name} ({n} из {len(failures)})."

    return {
        "user": user,
        "total": len(rows),
        "logons": len(logons), "failures": len(failures), "lockouts": len(lockouts),
        "first_lockout": lockouts[-1]["time"] if lockouts else None,
        "last_lockout": lockouts[0]["time"] if lockouts else None,
        "last_logon": logons[0]["time"] if logons else None,
        "failure_sources": [{"name": k, "count": v} for k, v in sources.most_common(10)],
        "lockout_sources": [{"name": k, "count": v} for k, v in lock_sources.most_common(10)],
        "failure_reasons": [{"name": k, "count": v} for k, v in reasons.most_common()],
        "dcs": [{"name": k, "count": v} for k, v in Counter(r["dc"] for r in failures + lockouts).most_common()],
        "computers": [{"name": k, "count": v} for k, v in Counter(
            r["computer"] or r["ip"] for r in logons if r["computer"] or r["ip"]).most_common(10)],
        "probable_cause": probable,
        "timeline": rows[:300],
    }


def infrastructure() -> list[dict]:
    result = []
    for s in db.dc_statuses():
        health = json.loads(s["health"] or "{}")
        checks = []
        services = health.get("services", [])
        stopped = [x["name"] for x in services if x["status"] != "Running"]
        if "dns_resolved" in health:
            checks.append(_check("DNS-имя", health["dns_resolved"],
                                 "найдено" if health["dns_resolved"]
                                 else f"не найдено, подключение по IP {health['address']}", warn=True))
        checks.append(_check("Доступность", bool(s["online"]), "в сети" if s["online"] else "недоступен"))
        checks.append(_check("WinRM", bool(s["winrm"]) and not s["error"],
                             "подключение есть" if not s["error"] else s["error"]))
        if services:
            checks.append(_check("Службы AD DS", not stopped,
                                 "все запущены" if not stopped else "остановлены: " + ", ".join(stopped)))
        if "repl_failures" in health:
            rf = health["repl_failures"]
            checks.append(_check("Репликация", rf == 0, "ошибок нет" if rf == 0 else
                                 ("нет данных" if rf is None else f"ошибок: {rf}"), warn=rf is None))
        if "sysvol" in health:
            ok = health["sysvol"] and health.get("netlogon")
            checks.append(_check("SYSVOL / NETLOGON", ok, "общие папки доступны" if ok else "нет общей папки"))
        for key, label in (("dns_errors", "Ошибки DNS"), ("ds_errors", "Ошибки AD DS"),
                           ("kerberos_errors", "Ошибки Kerberos")):
            if key in health:
                n = health[key]
                checks.append(_check(label, n == 0, f"за 24 ч: {n}", warn=0 < n < 5))
        if "time_offset_sec" in health:
            off = health["time_offset_sec"]
            checks.append(_check("Синхронизация времени", abs(off) < 5,
                                 f"расхождение {off:+.1f} с", warn=abs(off) < 60))
        state = ("error" if any(c["state"] == "error" for c in checks)
                 else "warn" if any(c["state"] == "warn" for c in checks) else "ok")
        result.append({**{k: s[k] for k in ("name", "host", "last_poll", "last_event", "error")},
                       "uptime_hours": health.get("uptime_hours"), "state": state, "checks": checks})
    return result


def _check(name: str, ok: bool, text: str, warn: bool = False) -> dict:
    return {"name": name, "state": "ok" if ok else ("warn" if warn else "error"), "text": text}
