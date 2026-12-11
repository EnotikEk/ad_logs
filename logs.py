import winrm
import json
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

# ================== НАСТРОЙКИ ПОДКЛЮЧЕНИЯ ==================
DC_HOST = ""      # FQDN или IP контроллера домена / сервера
DC_USER = ""     # доменная учетная запись с правами чтения логов
DC_PASS = ""               # пароль (лучше хранить в защищенном виде)

# Сколько последних часов анализировать
HOURS_BACK = 24

# Куда сохранять Excel-отчеты (по умолчанию — рядом со скриптом)
REPORT_DIR = Path(__file__).parent

# ================== ПОДКЛЮЧЕНИЕ ==================
try:
    session = winrm.Session(
        DC_HOST,
        auth=(DC_USER, DC_PASS),
        transport="ntlm",          # для доменной аутентификации; можно "kerberos"
        server_cert_validation="ignore"  # только для тестовой среды с самоподписанным сертификатом
    )
except Exception as e:
    raise SystemExit(f"Не удалось создать сессию WinRM: {e}")

# ================== ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ==================

def run_ps(script: str) -> str:
    """Выполняет PowerShell-скрипт на удаленном сервере и возвращает stdout."""
    # Вывод в UTF-8, иначе кириллица в именах приходит как «?»
    # exit 0 в конце: иначе powershell.exe возвращает 1 даже после перехваченной ошибки
    # (например, «событий не найдено»); настоящие ошибки через throw всё равно дают 1
    result = session.run_ps("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n" + script + "\nexit 0")
    if result.status_code != 0:
        raise RuntimeError(
            f"PowerShell завершился с кодом {result.status_code}\n"
            f"STDERR: {result.std_err.decode('utf-8', errors='replace')}"
        )
    return result.std_out.decode("utf-8", errors="replace")


def parse_event_xml(xml_string: str) -> dict:
    """
    Разбирает XML одного события Windows и возвращает словарь
    с основными полями EventData.
    """
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    root = ET.fromstring(xml_string)
    data = {}
    for data_elem in root.findall(".//e:EventData/e:Data", ns):
        name = data_elem.attrib.get("Name")
        if name:
            data[name] = data_elem.text or ""
    # Добавим системные поля
    system = root.find("e:System", ns)
    if system is not None:
        for tag in ("EventID", "TimeCreated", "Computer"):
            elem = system.find(f"e:{tag}", ns)
            if elem is not None:
                data[tag] = elem.text or elem.attrib.get("SystemTime", "")
    return data


def get_events(event_id: int, hours_back: int = 24) -> list[dict]:
    """
    Запрашивает события с указанным EventID за последние N часов.
    Возвращает список словарей с полями EventData.
    """
    # Время начала считаем на сервере, чтобы не зависеть от часового пояса клиента
    # Get-WinEvent с FilterHashtable — эффективный способ фильтрации на стороне сервера
    ps_script = f"""
    $start = (Get-Date).AddHours(-{hours_back})
    try {{
        Get-WinEvent -FilterHashtable @{{
            LogName = 'Security';
            Id = {event_id};
            StartTime = $start
        }} -ErrorAction Stop |
        ForEach-Object {{ $_.ToXml() }}
    }} catch {{
        # «Событий не найдено» — не ошибка; остальное (например, нет доступа) пробрасываем
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {{ throw }}
    }}
    """
    xml_output = run_ps(ps_script)
    events = []
    # Get-WinEvent возвращает XML-фрагменты, разделенные переводами строк.
    # Простейший способ — обернуть весь вывод в <Events> и распарсить.
    if not xml_output.strip():
        return events
    wrapped = f"<Events>{xml_output}</Events>"
    try:
        root = ET.fromstring(wrapped)
        # Элементы <Event> находятся в пространстве имен схемы событий Windows
        ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
        for event_elem in root.findall("e:Event", ns):
            xml_str = ET.tostring(event_elem, encoding="unicode")
            events.append(parse_event_xml(xml_str))
    except ET.ParseError as e:
        print(f"[!] Ошибка разбора XML для EventID {event_id}: {e}")
    return events


def normalize_user(value: str | None) -> str:
    """Убирает доменную часть из имени пользователя, если нужно."""
    if not value:
        return "—"
    return value.split("\\")[-1]

def parse_time(value: str) -> datetime | str:
    """
    Переводит SystemTime события (UTC, ISO 8601 с 7 знаками после запятой)
    в местное время без часового пояса — в таком виде Excel понимает дату.
    """
    if not value:
        return ""
    try:
        base, _, frac = value.rstrip("Z").partition(".")
        dt = datetime.fromisoformat(f"{base}.{frac[:6] or '0'}+00:00")
        return dt.astimezone().replace(tzinfo=None)
    except ValueError:
        return value

# ================== АНАЛИЗ ==================

def analyze_failed_logons(hours_back: int = 24) -> list[list]:
    """
    Событие 4625: неудачный вход (неверный пароль, заблокированная учетная запись и т.п.).
    Ключевые поля: TargetUserName, WorkstationName, IpAddress, Status/SubStatus.
    """
    print("\n" + "=" * 60)
    print("НЕУДАЧНЫЕ ПОПЫТКИ ВХОДА (Event ID 4625)")
    print("=" * 60)
    events = get_events(4625, hours_back)
    if not events:
        print("За указанный период событий 4625 не найдено.")
        return []

    rows = []
    for ev in events:
        user = normalize_user(ev.get("TargetUserName"))
        workstation = ev.get("WorkstationName") or "—"
        ip = ev.get("IpAddress") or "—"
        status = ev.get("Status") or "—"
        sub_status = ev.get("SubStatus") or "—"
        time_created = parse_time(ev.get("TimeCreated", ""))
        print(
            f"[{time_created}]  Пользователь: {user:<20}  "
            f"Компьютер/источник: {workstation:<20}  IP: {ip:<15}  "
            f"Status/SubStatus: {status}/{sub_status}"
        )
        rows.append([time_created, user, workstation, ip, status, sub_status])
    return rows


def analyze_user_creation(hours_back: int = 24) -> list[list]:
    """
    Событие 4720: создана новая учетная запись пользователя.
    SubjectUserName — кто создал; TargetUserName — кого создали.
    """
    print("\n" + "=" * 60)
    print("СОЗДАНИЕ НОВЫХ УЧЕТНЫХ ЗАПИСЕЙ (Event ID 4720)")
    print("=" * 60)
    events = get_events(4720, hours_back)
    if not events:
        print("За указанный период событий 4720 не найдено.")
        return []

    rows = []
    for ev in events:
        new_user = normalize_user(ev.get("TargetUserName"))
        creator = normalize_user(ev.get("SubjectUserName"))
        creator_domain = ev.get("SubjectDomainName") or "—"
        time_created = parse_time(ev.get("TimeCreated", ""))
        print(
            f"[{time_created}]  Новый сотрудник: {new_user:<20}  "
            f"Создал: {creator} ({creator_domain})"
        )
        rows.append([time_created, new_user, creator, creator_domain])
    return rows


def analyze_successful_logons(hours_back: int = 24) -> list[list]:
    """
    Событие 4624: успешный вход.
    Показывает, под какой учетной записью и с какого компьютера/адреса выполнялся вход.
    """
    print("\n" + "=" * 60)
    print("УСПЕШНЫЕ ВХОДЫ (Event ID 4624)")
    print("=" * 60)
    events = get_events(4624, hours_back)
    if not events:
        print("За указанный период событий 4624 не найдено.")
        return []

    rows = []
    for ev in events:
        user = normalize_user(ev.get("TargetUserName"))
        workstation = ev.get("WorkstationName") or "—"
        ip = ev.get("IpAddress") or "—"
        logon_type = ev.get("LogonType") or "—"
        time_created = parse_time(ev.get("TimeCreated", ""))
        print(
            f"[{time_created}]  Учетная запись: {user:<20}  "
            f"Компьютер: {workstation:<20}  IP: {ip:<15}  Тип входа: {logon_type}"
        )
        rows.append([time_created, user, workstation, ip, logon_type])
    return rows

# ================== ЭКСПОРТ В EXCEL ==================

def add_sheet(wb: Workbook, title: str, headers: list[str], rows: list[list]):
    """Создает лист с заголовком, автофильтром и подобранной шириной столбцов."""
    ws = wb.create_sheet(title)
    ws.append(headers)
    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = PatternFill("solid", fgColor="305496")
    for row in rows:
        ws.append(row)

    # Столбец со временем — в формате даты Excel
    for (cell,) in ws.iter_rows(min_row=2, max_col=1):
        if isinstance(cell.value, datetime):
            cell.number_format = "DD.MM.YYYY HH:MM:SS"

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    for col in ws.columns:
        width = max(len(str(c.value)) if c.value is not None else 0 for c in col)
        ws.column_dimensions[get_column_letter(col[0].column)].width = min(max(width, 19) + 2, 50)


def save_report(failed: list[list], created: list[list], success: list[list]) -> str:
    """Сохраняет результаты анализа в Excel: каждый тип событий — на своем листе."""
    wb = Workbook()
    wb.remove(wb.active)
    add_sheet(wb, "Неудачные входы (4625)",
              ["Время", "Пользователь", "Компьютер/источник", "IP", "Status", "SubStatus"],
              failed)
    add_sheet(wb, "Новые учетки (4720)",
              ["Время", "Новая учетная запись", "Кто создал", "Домен создателя"],
              created)
    add_sheet(wb, "Успешные входы (4624)",
              ["Время", "Учетная запись", "Компьютер", "IP", "Тип входа"],
              success)

    filename = REPORT_DIR / f"security_{DC_HOST}_{datetime.now():%Y-%m-%d_%H-%M}.xlsx"
    wb.save(filename)
    return str(filename)


# ================== ЗАПУСК ==================
if __name__ == "__main__":
    print(f"Анализ журнала Security на {DC_HOST} за последние {HOURS_BACK} ч.")
    failed = analyze_failed_logons(HOURS_BACK)
    created = analyze_user_creation(HOURS_BACK)
    success = analyze_successful_logons(HOURS_BACK)
    print(f"\nОтчет сохранен: {save_report(failed, created, success)}")
