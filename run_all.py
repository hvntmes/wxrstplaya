"""Запуск модуля авторизации, модуля уведомлений и веб-приложения одной командой."""
import os
import threading

from werkzeug.serving import make_server

from auth_service.app import create_app as auth_app
from notify_service.app import create_app as notify_app
from web.app import create_app as web_app

SERVERS = [
    ('Модуль авторизации', auth_app, int(os.environ.get('AUTH_PORT', 5001))),
    ('Модуль уведомлений', notify_app, int(os.environ.get('NOTIFY_PORT', 5002))),
    ('Веб-приложение', web_app, int(os.environ.get('WEB_PORT', 5000))),
]

if __name__ == '__main__':
    threads = []
    for name, factory, port in SERVERS:
        server = make_server('127.0.0.1', port, factory(), threaded=True)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        threads.append(t)
        print(f'{name}, адрес http://127.0.0.1:{port}')
    for t in threads:
        t.join()
