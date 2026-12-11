"""
Настройки дашборда. Любое значение можно переопределить переменной окружения,
чтобы не хранить пароль в коде:

    set AD_USER=ad-audit
    set AD_PASS=...
    set AD_DEMO=0
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).parent

APP_NAME = "Active Directory — мониторинг и аналитика"
APP_VERSION = "1.0.0"
APP_DEVELOPER = "Шаров Максим"

# Контроллеры домена: отображаемое имя -> адрес (FQDN или IP)
DOMAIN_CONTROLLERS = {
    "DC-01": os.getenv("AD_DC1", "dc.volgo-balt.ru"),
}
# Запасные IP: используются, только если имя DC не находится в DNS
# (например, рабочий VPN не передаёт DNS-сервер домена)
DC_FALLBACK_IPS = {
    "dc.volgo-balt.ru": os.getenv("AD_DC1_IP", "192.168.254.8"),
}

AD_USER = os.getenv("AD_USER", "ad-audit")
AD_PASS = os.getenv("AD_PASS", "")
WINRM_TRANSPORT = os.getenv("AD_TRANSPORT", "ntlm")  # ntlm или kerberos

# Демо-режим: синтетические события без подключения к AD.
# Включается автоматически, если пароль не задан.
DEMO_MODE = os.getenv("AD_DEMO", "1" if not AD_PASS else "0") == "1"

# Как часто опрашивать DC (секунды) и за сколько часов брать события при первом запуске
POLL_INTERVAL = int(os.getenv("AD_POLL_INTERVAL", "300"))
INITIAL_HOURS = int(os.getenv("AD_INITIAL_HOURS", "168"))
# Ограничение на число событий за один опрос одного DC (4624 на DC очень много)
MAX_EVENTS_PER_POLL = int(os.getenv("AD_MAX_EVENTS", "5000"))
# Входы компьютеров (имя оканчивается на $) — шум, по умолчанию не сохраняем
SKIP_MACHINE_ACCOUNTS = True
# Учётки, чьи успешные входы (4624, 4672) не сохраняем. Сам дашборд при каждом
# опросе входит на DC под AD_USER — без этого журнал засоряется его же входами.
IGNORED_LOGON_ACCOUNTS = {AD_USER.split("\\")[-1].split("@")[0].lower()}

# Рабочее время: входы вне его помечаются как подозрительные
WORK_HOURS = (8, 20)
# Порог подбора пароля: столько ошибок входа одного пользователя за окно (минут)
BRUTEFORCE_THRESHOLD = 5
BRUTEFORCE_WINDOW_MIN = 10

# Привилегированные группы: добавление в них — критическое событие
PRIVILEGED_GROUPS = {
    "domain admins", "enterprise admins", "schema admins", "administrators",
    "account operators", "backup operators", "server operators",
    "администраторы домена", "администраторы предприятия", "администраторы схемы",
    "администраторы",
}
# Учётки, считающиеся административными (по префиксу/имени)
ADMIN_ACCOUNT_PREFIXES = ("admin", "adm_", "administrator", "администратор")
# Сервисные учётки: их ночные входы не считаются подозрительными
SERVICE_ACCOUNT_PREFIXES = ("svc_", "service_", "sql", "backup")

# Демо-данные хранятся отдельно, чтобы не смешиваться с реальными событиями
DB_PATH = BASE_DIR / ("events_demo.db" if DEMO_MODE else "events.db")

# Адрес веб-интерфейса. Порты 5000–6400 на этом ПК заняты Docker или зарезервированы
# Hyper-V/WSL (список: netsh int ipv4 show excludedportrange protocol=tcp)
HOST = os.getenv("AD_HOST", "0.0.0.0")
PORT = int(os.getenv("AD_PORT", "8050"))
