"""
Справочник событий безопасности AD и приведение «сырых» полей EventData
к единой записи, с которой работают база, аналитика и интерфейс.
"""
from datetime import datetime

import config

# Уровни важности по возрастанию
SEVERITIES = ["low", "medium", "high", "critical"]
SEVERITY_LABELS = {"low": "Низкий", "medium": "Средний", "high": "Высокий", "critical": "Критический"}

CATEGORIES = {
    "logon": "Успешные входы",
    "failure": "Ошибки входа",
    "lockout": "Блокировки",
    "changes": "Изменения AD",
    "admin": "Администраторы",
}

# event_id -> (название, категория, базовая важность, рекомендация)
CATALOG = {
    4624: ("Успешный вход в систему", "logon", "low",
           "Сопоставить с обращением пользователя или плановыми изменениями."),
    4625: ("Отказ во входе", "failure", "medium",
           "Проверить источник попыток. Серия ошибок с одного IP — признак подбора пароля "
           "или сохранённого старого пароля (диск, служба, телефон)."),
    4740: ("Учётная запись заблокирована", "lockout", "high",
           "Найти компьютер-источник (поле «Компьютер»), проверить сохранённые пароли, "
           "подключённые диски, службы и мобильные устройства пользователя."),
    4720: ("Создана учётная запись", "changes", "high",
           "Убедиться, что создание согласовано (заявка, приказ о приёме)."),
    4726: ("Удалена учётная запись", "changes", "high",
           "Убедиться, что удаление согласовано (увольнение, заявка)."),
    4722: ("Учётная запись включена", "changes", "medium",
           "Проверить основание для включения учётной записи."),
    4725: ("Учётная запись отключена", "changes", "medium",
           "Проверить основание для отключения учётной записи."),
    4723: ("Пользователь сменил пароль", "changes", "low",
           "Штатное действие пользователя."),
    4724: ("Пароль сброшен администратором", "changes", "medium",
           "Сопоставить с заявкой пользователя в службу поддержки."),
    4738: ("Изменены атрибуты пользователя", "changes", "medium",
           "Сопоставить с обращением пользователя или плановыми изменениями."),
    4728: ("Добавлен в глобальную группу", "changes", "high",
           "Проверить согласование изменения членства в группе."),
    4729: ("Исключён из глобальной группы", "changes", "medium",
           "Проверить согласование изменения членства в группе."),
    4732: ("Добавлен в локальную группу", "changes", "high",
           "Проверить согласование изменения членства в группе."),
    4733: ("Исключён из локальной группы", "changes", "medium",
           "Проверить согласование изменения членства в группе."),
    4756: ("Добавлен в универсальную группу", "changes", "high",
           "Проверить согласование изменения членства в группе."),
    4757: ("Исключён из универсальной группы", "changes", "medium",
           "Проверить согласование изменения членства в группе."),
    5136: ("Изменён объект AD", "changes", "high",
           "Проверить, кто и какой атрибут изменил, и было ли изменение плановым."),
    4672: ("Назначены особые привилегии при входе", "admin", "medium",
           "Убедиться, что учётная запись используется её владельцем и по назначению."),
    4719: ("Изменена политика аудита", "admin", "critical",
           "Немедленно выяснить, кто и зачем изменил аудит: так скрывают следы атаки."),
    1102: ("Журнал безопасности очищен", "admin", "critical",
           "Немедленно выяснить причину очистки журнала — типичный признак сокрытия следов."),
}

EVENT_IDS = sorted(CATALOG)

LOGON_TYPES = {
    "2": "Интерактивный", "3": "Сетевой", "4": "Пакетный", "5": "Служба",
    "7": "Разблокировка", "8": "Сетевой (открытый текст)", "9": "Новые учётные данные",
    "10": "Удалённый (RDP)", "11": "Кэшированный",
}

FAILURE_REASONS = {
    "0xc000006a": "неверный пароль",
    "0xc0000064": "пользователь не существует",
    "0xc0000234": "учётная запись заблокирована",
    "0xc0000072": "учётная запись отключена",
    "0xc000006f": "вход вне разрешённого времени",
    "0xc0000070": "вход с неразрешённого компьютера",
    "0xc0000071": "срок действия пароля истёк",
    "0xc0000193": "срок действия учётной записи истёк",
    "0xc0000224": "требуется смена пароля",
    "0xc000015b": "тип входа не разрешён",
    "0xc000006d": "неверные учётные данные",
}

OPERATION_TYPES = {"%%14674": "добавлено значение", "%%14675": "удалено значение"}


def _clean(value: str | None) -> str:
    if not value or value in ("-", "%%1793", "%%1794"):
        return ""
    return value.strip()


def _cn(dn: str) -> str:
    """CN=Иванов Иван,OU=... -> Иванов Иван"""
    dn = _clean(dn)
    if dn.upper().startswith("CN="):
        return dn[3:].split(",")[0].replace("\\", "")
    return dn


def is_privileged_group(name: str) -> bool:
    return name.strip().lower() in config.PRIVILEGED_GROUPS


def is_admin_account(name: str) -> bool:
    low = name.lower()
    return low.startswith(config.ADMIN_ACCOUNT_PREFIXES) or low.endswith(".adm")


def normalize(dc: str, event_id: int, record_id: int, time: datetime, data: dict) -> dict | None:
    """
    Превращает поля события в запись для базы.
    Возвращает None для событий, которые не нужно хранить (шум).
    """
    title, category, severity, _ = CATALOG[event_id]
    user = actor = target = computer = ip = details = ""

    subject = _clean(data.get("SubjectUserName"))
    target_user = _clean(data.get("TargetUserName"))

    if event_id in (4624, 4625):
        user = target_user
        computer = _clean(data.get("WorkstationName"))
        ip = _clean(data.get("IpAddress")).removeprefix("::ffff:")
        if ip in ("::1", "127.0.0.1"):
            ip = ""
        logon_type = LOGON_TYPES.get(data.get("LogonType", ""), data.get("LogonType", ""))
        details = f"Тип входа: {logon_type}" if logon_type else ""
        if event_id == 4625:
            code = (_clean(data.get("SubStatus")) or _clean(data.get("Status"))).lower()
            reason = FAILURE_REASONS.get(code, code)
            title = f"Отказ во входе: {reason}" if reason else title
    elif event_id == 4740:
        user = target_user
        computer = _clean(data.get("TargetDomainName"))  # здесь Windows пишет компьютер-источник
    elif event_id in (4728, 4729, 4732, 4733, 4756, 4757):
        user = _cn(data.get("MemberName", "")) or _clean(data.get("MemberSid"))
        actor = subject
        target = target_user
        details = f"Группа: {target}"
    elif event_id == 5136:
        actor = subject
        user = _cn(data.get("ObjectDN", ""))
        attr = _clean(data.get("AttributeLDAPDisplayName"))
        op = OPERATION_TYPES.get(data.get("OperationType", ""), "")
        target = attr
        value = _clean(data.get("AttributeValue"))
        details = f"Атрибут {attr}: {op} «{value[:120]}»" if attr else ""
    elif event_id in (4672, 4719, 1102):
        user = subject
        actor = subject
    else:  # операции над учётными записями: 4720, 4726, 4722, 4725, 4723, 4724, 4738
        user = target_user
        actor = subject

    if config.SKIP_MACHINE_ACCOUNTS and event_id in (4624, 4672) and (
        user.endswith("$") or user.upper() in ("SYSTEM", "ANONYMOUS LOGON", "СИСТЕМА", "LOCAL SERVICE", "NETWORK SERVICE")
    ):
        return None
    if event_id in (4624, 4672) and user.lower() in config.IGNORED_LOGON_ACCOUNTS:
        return None

    # Повышение важности по контексту
    if target and event_id in (4728, 4732, 4756) and is_privileged_group(target):
        severity = "critical"
        title = f"Добавлен в привилегированную группу {target}"
    elif target and event_id in (4729, 4733, 4757) and is_privileged_group(target):
        severity = "high"
    elif event_id == 4625 and is_admin_account(user):
        severity = "high"
    elif (event_id == 4624 and not user.lower().startswith(config.SERVICE_ACCOUNT_PREFIXES)
          and not (config.WORK_HOURS[0] <= time.hour < config.WORK_HOURS[1])):
        severity = "medium"
        details = (details + "; " if details else "") + "вход в нерабочее время"

    return {
        "dc": dc, "record_id": record_id, "event_id": event_id,
        "time": time.isoformat(timespec="seconds"),
        "category": category, "title": title, "severity": severity,
        "user": user, "actor": actor, "target": target,
        "computer": computer, "ip": ip, "details": details,
    }


def recommendation(event: dict) -> str:
    if event["severity"] == "critical" and event["event_id"] in (4728, 4732, 4756):
        return ("Срочно подтвердить добавление в привилегированную группу у ответственного. "
                "Если изменение не согласовано — исключить пользователя и начать расследование.")
    if event["event_id"] == 4624 and "нерабочее" in event.get("details", ""):
        return "Вход в нерабочее время: уточнить у пользователя, был ли это он."
    return CATALOG.get(event["event_id"], ("", "", "", ""))[3]
