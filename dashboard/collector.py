"""
Сбор событий и состояния контроллеров домена по WinRM.
Работает в фоновом потоке: раз в POLL_INTERVAL секунд забирает новые события
каждого DC и проверяет его состояние (службы, репликация, SYSVOL, ошибки).
"""
import json
import socket
import threading
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone

import winrm

import config
import db
import events

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}

_wakeup = threading.Event()
_running = threading.Event()

EVENTS_PS = """
$start = [System.DateTimeOffset]::Parse("{start}").LocalDateTime
try {{
    Get-WinEvent -Oldest -MaxEvents {max_events} -FilterHashtable @{{
        LogName = 'Security'; Id = @({ids}); StartTime = $start
    }} -ErrorAction Stop | ForEach-Object {{ $_.ToXml() }}
}} catch {{
    # «Событий не найдено» — не ошибка; остальное (например, нет доступа) пробрасываем
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {{ throw }}
}}
"""

HEALTH_PS = r"""
$since = (Get-Date).AddHours(-24)
function Count-Errors($log, $provider) {
    $f = @{ LogName = $log; Level = 1,2; StartTime = $since }
    if ($provider) { $f.ProviderName = $provider }
    @(Get-WinEvent -FilterHashtable $f -ErrorAction SilentlyContinue).Count
}
$r = [ordered]@{}
$r.services = @(Get-Service NTDS, DNS, Netlogon, Kdc, W32Time, DFSR -ErrorAction SilentlyContinue |
    ForEach-Object { [ordered]@{ name = $_.Name; status = $_.Status.ToString() } })
try { $r.repl_failures = @(Get-ADReplicationFailure -Target $env:COMPUTERNAME -ErrorAction Stop |
    Where-Object FailureCount -gt 0).Count } catch { $r.repl_failures = $null }
$r.sysvol = [bool](Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue)
$r.netlogon = [bool](Get-SmbShare -Name NETLOGON -ErrorAction SilentlyContinue)
$r.dns_errors = Count-Errors 'DNS Server'
$r.ds_errors = Count-Errors 'Directory Service'
$r.kerberos_errors = Count-Errors 'System' 'Microsoft-Windows-Kerberos-Key-Distribution-Center'
try {
    $users = @(Get-ADUser -Filter * -Properties Enabled -ErrorAction Stop)
    $r.users_total = $users.Count
    $r.users_disabled = @($users | Where-Object { -not $_.Enabled }).Count
    $r.users_locked = @(Search-ADAccount -LockedOut -UsersOnly -ErrorAction Stop).Count
} catch { }
$r.time_utc =(Get-Date).ToUniversalTime().ToString('o')
$r.uptime_hours = [math]::Round(((Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime).TotalHours, 1)
$r | ConvertTo-Json -Depth 4 -Compress
"""


def _session(host: str) -> winrm.Session:
    return winrm.Session(host, auth=(config.AD_USER, config.AD_PASS),
                         transport=config.WINRM_TRANSPORT, server_cert_validation="ignore",
                         operation_timeout_sec=120, read_timeout_sec=150)


# Без этого PowerShell пишет в кодировке консоли сервера (часто cp437),
# и кириллица в именах пользователей и групп превращается в «?»
UTF8_PREFIX = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n$OutputEncoding = [System.Text.Encoding]::UTF8\n"


def _run_ps(session: winrm.Session, script: str) -> str:
    # exit 0 в конце: иначе powershell.exe возвращает 1 даже после перехваченной ошибки
    # (например, «событий не найдено»); настоящие ошибки через throw всё равно дают 1
    result = session.run_ps(UTF8_PREFIX + script + "\nexit 0")
    if result.status_code != 0:
        raise RuntimeError(result.std_err.decode("utf-8", errors="replace")[:500])
    return result.std_out.decode("utf-8", errors="replace")


def _port_open(host: str, port: int, timeout: float = 3) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_time(value: str) -> datetime:
    """SystemTime (UTC, 7 знаков после запятой) -> местное время без часового пояса."""
    base, _, frac = value.rstrip("Z").partition(".")
    dt = datetime.fromisoformat(f"{base}.{frac[:6] or '0'}+00:00")
    return dt.astimezone().replace(tzinfo=None)


def parse_events(dc: str, xml_output: str) -> list[dict]:
    if not xml_output.strip():
        return []
    root = ET.fromstring(f"<Events>{xml_output}</Events>")
    rows = []
    for ev in root.findall("e:Event", NS):
        system = ev.find("e:System", NS)
        event_id = int(system.find("e:EventID", NS).text)
        record_id = int(system.find("e:EventRecordID", NS).text)
        when = _parse_time(system.find("e:TimeCreated", NS).attrib["SystemTime"])

        data = {d.attrib.get("Name"): d.text or "" for d in ev.findall("e:EventData/e:Data", NS)}
        # 1102 и некоторые другие события пишут поля в UserData
        user_data = ev.find("e:UserData", NS)
        if user_data is not None:
            for elem in user_data.iter():
                if len(elem) == 0:
                    data[elem.tag.split("}")[-1]] = elem.text or ""

        if event_id in events.CATALOG:
            row = events.normalize(dc, event_id, record_id, when, data)
            if row:
                rows.append(row)
    return rows


def _resolve(host: str) -> tuple[str, bool]:
    """Возвращает адрес для подключения и признак, что имя нашлось в DNS."""
    try:
        socket.getaddrinfo(host, None)
        return host, True
    except OSError:
        return config.DC_FALLBACK_IPS.get(host, host), False


def collect_dc(name: str, host: str):
    status = {"host": host, "last_poll": datetime.now().isoformat(timespec="seconds")}
    address, resolved = _resolve(host)
    status["online"] = int(_port_open(address, 389) or _port_open(address, 88))
    status["winrm"] = int(_port_open(address, 5985))
    if not status["winrm"]:
        reason = "Порт WinRM 5985 недоступен"
        if not resolved:
            reason = (f"Имя {host} не найдено в DNS, по запасному IP {address} " if address != host
                      else f"Имя {host} не найдено в DNS; ") + "порт WinRM 5985 недоступен"
        db.save_dc_status(name, **status, error=reason + " — подключён ли VPN?")
        return

    try:
        session = _session(address)
        last = db.last_event_time(name)
        start = (datetime.fromisoformat(last).astimezone() if last
                 else datetime.now().astimezone() - timedelta(hours=config.INITIAL_HOURS))
        ids = ", ".join(map(str, events.EVENT_IDS))

        # Догоняем пачками: пока DC отдаёт полную пачку, события ещё есть
        for _ in range(20):
            script = EVENTS_PS.format(start=start.isoformat(), ids=ids,
                                      max_events=config.MAX_EVENTS_PER_POLL)
            raw_count, rows = _fetch(session, name, script)
            db.insert_events(rows)
            if raw_count < config.MAX_EVENTS_PER_POLL or not rows:
                break
            start = datetime.fromisoformat(max(r["time"] for r in rows)).astimezone()

        health = json.loads(_run_ps(session, HEALTH_PS) or "{}")
        health["dns_resolved"] = resolved
        health["address"] = address
        if health.get("time_utc"):
            server = datetime.fromisoformat(health["time_utc"].replace("Z", "+00:00"))
            health["time_offset_sec"] = round((server - datetime.now(timezone.utc)).total_seconds(), 1)
        status.update(error="", health=json.dumps(health, ensure_ascii=False),
                      last_event=db.last_event_time(name))
    except Exception as e:  # noqa: BLE001 — любая ошибка DC показывается в интерфейсе
        status["error"] = f"{type(e).__name__}: {e}"[:500]
    db.save_dc_status(name, **status)


def _fetch(session, dc: str, script: str) -> tuple[int, list[dict]]:
    output = _run_ps(session, script)
    raw_count = output.count("<Event ")
    return raw_count, parse_events(dc, output)


def poll_once():
    for name, host in config.DOMAIN_CONTROLLERS.items():
        collect_dc(name, host)


def _loop():
    while True:
        _running.set()
        try:
            poll_once()
        finally:
            _running.clear()
        _wakeup.wait(config.POLL_INTERVAL)
        _wakeup.clear()


def start():
    threading.Thread(target=_loop, name="ad-collector", daemon=True).start()


def refresh_now():
    _wakeup.set()


def is_running() -> bool:
    return _running.is_set()
