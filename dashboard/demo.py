"""
Демо-режим: синтетические события за последние 7 дней для двух DC.
Проходят через ту же нормализацию, что и реальные события, и содержат
несколько «историй» для проверки расследований:
  * smirnova.e — ежедневные блокировки из-за старого пароля на WS-017;
  * admin.it   — ночной подбор пароля с 10.20.30.45, успешный вход и очистка журнала;
  * kuznetsov.d — добавлен в Domain Admins учёткой admin.sec.
"""
import json
import random
from datetime import datetime, timedelta

import db
import events

USERS = ["ivanov.a", "petrova.m", "smirnova.e", "fedorov.n", "kuznetsov.d", "sokolova.o",
         "popov.i", "volkova.t", "morozov.k", "lebedeva.s", "orlov.v", "zaitseva.n"]
SERVICES = {"service_1c": "SRV-1C", "svc_backup": "SRV-BACKUP"}
ADMINS = ["admin.it", "admin.sec"]
DCS = ["DC-01", "DC-02"]

ws = {u: f"WS-{i + 11:03d}" for i, u in enumerate(USERS)}
ip = {u: f"192.168.10.{i + 11}" for i, u in enumerate(USERS)}
ws.update(SERVICES)
ip.update({"service_1c": "192.168.20.5", "svc_backup": "192.168.20.7",
           "admin.it": "192.168.10.200", "admin.sec": "192.168.10.201"})
ws.update({"admin.it": "WS-ADM01", "admin.sec": "WS-ADM02"})


class _Gen:
    def __init__(self):
        self.rows = []
        self.record = {dc: 100000 for dc in DCS}

    def add(self, event_id: int, when: datetime, dc: str | None = None, **data):
        dc = dc or random.choice(DCS)
        self.record[dc] += 1
        row = events.normalize(dc, event_id, self.record[dc], when, data)
        if row:
            self.rows.append(row)

    def logon(self, user, when, logon_type="3", **kw):
        self.add(4624, when, TargetUserName=user, WorkstationName=kw.get("ws", ws.get(user, "")),
                 IpAddress=kw.get("ip", ip.get(user, "")), LogonType=logon_type)

    def fail(self, user, when, sub="0xc000006a", **kw):
        self.add(4625, when, kw.get("dc"), TargetUserName=user,
                 WorkstationName=kw.get("ws", ws.get(user, "")),
                 IpAddress=kw.get("ip", ip.get(user, "")), LogonType="3",
                 Status="0xc000006d", SubStatus=sub)


def generate(days: int = 7) -> list[dict]:
    random.seed(42)
    g = _Gen()
    now = datetime.now().replace(microsecond=0)
    start = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0)

    for d in range(days):
        day = start + timedelta(days=d)
        if day.weekday() >= 5:
            active = random.sample(USERS, 2)
        else:
            active = USERS

        # Обычные входы сотрудников в рабочее время
        for u in active:
            for _ in range(random.randint(1, 2)):
                g.logon(u, day + timedelta(hours=random.uniform(8.2, 18.5)), random.choice("23"))
            if random.random() < 0.15:  # опечатка в пароле
                g.fail(u, day + timedelta(hours=random.uniform(8.5, 18)))
        # Сервисные учётки: ночные задания
        g.logon("svc_backup", day + timedelta(hours=2, minutes=random.randint(0, 10)), "4")
        for h in (9, 13, 17):
            g.logon("service_1c", day + timedelta(hours=h, minutes=random.randint(0, 59)), "5")
        # Работа администраторов
        for a in ADMINS:
            t = day + timedelta(hours=random.uniform(9, 17))
            g.logon(a, t, "10")
            g.add(4672, t + timedelta(seconds=1), SubjectUserName=a)

        # История 1: smirnova.e — старый пароль на WS-017 блокирует учётку каждый день
        t = day + timedelta(hours=random.uniform(9, 12))
        for k in range(5):
            g.fail("smirnova.e", t + timedelta(seconds=20 * k), ws="WS-017", ip="192.168.10.57", dc="DC-02")
        g.add(4740, t + timedelta(seconds=101), "DC-02", TargetUserName="smirnova.e",
              TargetDomainName="WS-017", SubjectUserName="DC-02$")
        if d % 2 == 0:
            g.add(4724, t + timedelta(minutes=25), TargetUserName="smirnova.e", SubjectUserName="admin.it")

        # Случайные изменения атрибутов
        if day.weekday() < 5:
            u = random.choice(USERS)
            t = day + timedelta(hours=random.uniform(10, 17))
            g.add(4738, t, TargetUserName=u, SubjectUserName="admin.it")
            g.add(5136, t + timedelta(seconds=2), SubjectUserName="admin.it",
                  ObjectDN=f"CN={u},OU=Users,DC=volgo-balt,DC=ru",
                  AttributeLDAPDisplayName=random.choice(["title", "department", "telephoneNumber"]),
                  AttributeValue=random.choice(["Ведущий специалист", "Бухгалтерия", "+7 8442 00-00-00"]),
                  OperationType="%%14674")

    # Вход в нерабочее время сотрудником
    g.logon("orlov.v", start + timedelta(days=days - 3, hours=23, minutes=12), "10")

    # Новый сотрудник: создание, включение, группы
    t = start + timedelta(days=days - 4, hours=10, minutes=5)
    g.add(4720, t, "DC-01", TargetUserName="novikov.p", SubjectUserName="admin.it")
    g.add(4722, t + timedelta(seconds=30), "DC-01", TargetUserName="novikov.p", SubjectUserName="admin.it")
    g.add(4728, t + timedelta(minutes=1), "DC-01", TargetUserName="Бухгалтерия",
          MemberName="CN=novikov.p,OU=Users,DC=volgo-balt,DC=ru", SubjectUserName="admin.it")
    # Увольнение
    t = start + timedelta(days=days - 2, hours=16, minutes=40)
    g.add(4725, t, "DC-01", TargetUserName="lebedeva.s", SubjectUserName="admin.it")
    g.add(4726, t + timedelta(days=1, minutes=-200), "DC-01", TargetUserName="old.user", SubjectUserName="admin.it")

    # История 3: добавление в Domain Admins
    t = start + timedelta(days=days - 2, hours=14, minutes=35)
    g.add(4728, t, "DC-01", TargetUserName="Domain Admins",
          MemberName="CN=kuznetsov.d,OU=Users,DC=volgo-balt,DC=ru", SubjectUserName="admin.sec")
    g.add(4732, t + timedelta(minutes=3), "DC-01", TargetUserName="Backup Operators",
          MemberName="CN=svc_backup,OU=Service,DC=volgo-balt,DC=ru", SubjectUserName="admin.sec")

    # История 2: ночной подбор пароля admin.it, вход, очистка журнала
    t = start + timedelta(days=days - 3, hours=3, minutes=12)
    for k in range(14):
        g.fail("admin.it", t + timedelta(seconds=15 * k), ws="", ip="10.20.30.45", dc="DC-01")
    for k, name in enumerate(["administrator", "admin", "test"]):
        g.fail(name, t + timedelta(minutes=4, seconds=10 * k), sub="0xc0000064", ws="", ip="10.20.30.45")
    g.logon("admin.it", t + timedelta(minutes=8), "3", ws="", ip="10.20.30.45")
    g.add(4672, t + timedelta(minutes=8, seconds=1), "DC-01", SubjectUserName="admin.it")
    g.add(4719, t + timedelta(minutes=15), "DC-01", SubjectUserName="admin.it")
    g.add(1102, t + timedelta(minutes=19), "DC-01", SubjectUserName="admin.it")

    return [r for r in g.rows if r["time"] <= now.isoformat()]


DEMO_HEALTH = {
    "DC-01": {"services": [{"name": n, "status": "Running"} for n in
                           ("NTDS", "DNS", "Netlogon", "Kdc", "W32Time", "DFSR")],
              "repl_failures": 0, "sysvol": True, "netlogon": True, "dns_errors": 0,
              "ds_errors": 0, "kerberos_errors": 0, "time_offset_sec": 0.3, "uptime_hours": 412.5,
              "users_total": 148, "users_disabled": 17, "users_locked": 1},
    "DC-02": {"services": [{"name": n, "status": "Stopped" if n == "W32Time" else "Running"} for n in
                           ("NTDS", "DNS", "Netlogon", "Kdc", "W32Time", "DFSR")],
              "repl_failures": 1, "sysvol": True, "netlogon": True, "dns_errors": 3,
              "ds_errors": 1, "kerberos_errors": 0, "time_offset_sec": 7.8, "uptime_hours": 96.2,
              "users_total": 148, "users_disabled": 17, "users_locked": 1},
}


def load():
    """Перезаполняет базу демо-данными."""
    db.clear_events()
    rows = generate()
    db.insert_events(rows)
    now = datetime.now().isoformat(timespec="seconds")
    for dc in DCS:
        last = max((r["time"] for r in rows if r["dc"] == dc), default=None)
        db.save_dc_status(dc, host=f"{dc.lower()}.demo", online=1, winrm=1, last_poll=now,
                          last_event=last, error="", health=json.dumps(DEMO_HEALTH[dc]))
    return len(rows)
