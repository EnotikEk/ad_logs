"""
Веб-дашборд мониторинга и аудита Active Directory.

Запуск:
    python app.py                 # http://localhost:8050
Режим работы задаётся в config.py (демо или сбор с DC по WinRM).
"""
import io
from datetime import datetime

from flask import Flask, abort, jsonify, render_template, request, send_file
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter

import analytics
import collector
import config
import db
import demo
import events

app = Flask(__name__)
app.json.ensure_ascii = False


@app.get("/")
def index():
    return render_template("index.html", demo=config.DEMO_MODE, categories=events.CATEGORIES,
                           app_name=config.APP_NAME, version=config.APP_VERSION,
                           developer=config.APP_DEVELOPER, year=datetime.now().year,
                           catalog={k: v[0] for k, v in events.CATALOG.items()})


@app.get("/api/summary")
def api_summary():
    return jsonify(analytics.summary(request.args))


@app.get("/api/events")
def api_events():
    return jsonify(analytics.event_list(request.args))


@app.get("/api/events/<int:event_pk>")
def api_event(event_pk: int):
    event = analytics.event_detail(event_pk)
    if not event:
        abort(404)
    return jsonify(event)


@app.get("/api/findings")
def api_findings():
    return jsonify(analytics.findings(request.args))


@app.get("/api/users/<path:user>")
def api_user(user: str):
    return jsonify(analytics.investigate(user, request.args))


@app.get("/api/infrastructure")
def api_infrastructure():
    return jsonify({"demo": config.DEMO_MODE, "collecting": collector.is_running(),
                    "dcs": analytics.infrastructure()})


@app.post("/api/refresh")
def api_refresh():
    if config.DEMO_MODE:
        return jsonify({"ok": True, "loaded": demo.load()})
    collector.refresh_now()
    return jsonify({"ok": True})


EXPORT_COLUMNS = [("Время", "time"), ("Event ID", "event_id"), ("Событие", "title"),
                  ("Важность", "severity_label"), ("Пользователь / объект", "user"),
                  ("Кто выполнил", "actor"), ("Группа / атрибут", "target"),
                  ("Компьютер", "computer"), ("IP", "ip"), ("DC", "dc"), ("Подробности", "details")]


@app.get("/api/export.xlsx")
def api_export():
    """Выгрузка отфильтрованных событий в Excel: каждая категория — на своём листе."""
    rows = analytics.all_events(request.args)
    wb = Workbook()
    wb.remove(wb.active)
    for key, label in events.CATEGORIES.items():
        ws = wb.create_sheet(label)
        ws.append([c for c, _ in EXPORT_COLUMNS])
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="305496")
        for r in rows:
            if r["category"] == key:
                ws.append([datetime.fromisoformat(r[f]) if f == "time" else r[f] for _, f in EXPORT_COLUMNS])
        for (cell,) in ws.iter_rows(min_row=2, max_col=1):
            cell.number_format = "DD.MM.YYYY HH:MM:SS"
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        for col in ws.columns:
            width = max(len(str(c.value)) if c.value is not None else 0 for c in col)
            ws.column_dimensions[get_column_letter(col[0].column)].width = min(max(width, 12) + 2, 60)

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return send_file(buf, as_attachment=True,
                     download_name=f"ad_events_{datetime.now():%Y-%m-%d_%H-%M}.xlsx",
                     mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")


def initialize():
    db.init()
    if config.DEMO_MODE:
        print(f"Демо-режим: загружено {demo.load()} синтетических событий")
    else:
        print(f"Сбор событий с: {', '.join(config.DOMAIN_CONTROLLERS.values())}")
        removed = db.delete_logons_of(config.IGNORED_LOGON_ACCOUNTS)
        if removed:
            print(f"Удалено собственных входов сборщика из базы: {removed}")
        collector.start()


def main():
    initialize()
    host, port = config.HOST, config.PORT
    print(f"Дашборд: http://localhost:{port}")
    try:
        from waitress import serve
        serve(app, host=host, port=port, threads=8)
    except ImportError:
        app.run(host=host, port=port)


if __name__ == "__main__":
    main()
