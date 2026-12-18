"""Тестовый стенд: оба модуля запускаются на свободных портах во временном каталоге."""
import socket
import sqlite3
import threading
import time

import pytest
import requests
from werkzeug.serving import make_server

from auth_service.app import create_app as auth_app
from notify_service.app import create_app as notify_app

AUTH_TOKEN = 'test-auth-token'
NOTIFY_TOKEN = 'test-notify-token'
PASSWORD = 'court2026'


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, app, port):
        self.app, self.port = app, port
        self.srv = make_server('127.0.0.1', port, app, threaded=True)
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        self.srv.shutdown()
        self.srv.server_close()


class Stand:
    def __init__(self, tmp):
        self.tmp = tmp
        self.auth_port, self.notify_port = free_port(), free_port()
        self.auth_url = f'http://127.0.0.1:{self.auth_port}'
        self.notify_url = f'http://127.0.0.1:{self.notify_port}'
        self.notify = Server(notify_app({
            'DB_PATH': str(tmp / 'notify.sqlite'), 'SERVICE_TOKEN': NOTIFY_TOKEN,
            'AUTH_URL': self.auth_url, 'AUTH_TOKEN': AUTH_TOKEN,
            'SMS_FALLBACK_SECONDS': 2, 'WORKER_INTERVAL': 0.2,
        }), self.notify_port)
        self.start_auth()

    def start_auth(self):
        self.auth = Server(auth_app({
            'DB_PATH': str(self.tmp / 'auth.sqlite'), 'SERVICE_TOKEN': AUTH_TOKEN,
            'NOTIFY_URL': self.notify_url, 'NOTIFY_TOKEN': NOTIFY_TOKEN,
        }), self.auth_port)

    def stop(self):
        self.notify.app.extensions['notify']['worker'].stop()
        self.notify.stop()
        self.auth.stop()

    # ---------- помощники ----------
    def a(self, method, path, token=None, **kw):
        headers = kw.pop('headers', {})
        if token:
            headers['Authorization'] = f'Bearer {token}'
        return requests.request(method, self.auth_url + path, headers=headers, timeout=10, **kw)

    def n(self, method, path, token=NOTIFY_TOKEN, **kw):
        headers = kw.pop('headers', {})
        if token:
            headers['Authorization'] = f'Bearer {token}'
        return requests.request(method, self.notify_url + path, headers=headers, timeout=10, **kw)

    def login(self, phone, device, name='Телефон Android', password=PASSWORD):
        return self.a('POST', '/auth/v1/login', json={
            'phone': phone, 'password': password, 'device_token': device, 'device_name': name, 'platform': 'android'})

    def push_inbox(self, token):
        return [p for p in self.n('GET', '/emulator/push').json() if p['token'] == token]

    def sms_inbox(self, phone):
        return [s for s in self.n('GET', '/emulator/sms').json() if s['phone'] == phone]

    def wait(self, cond, timeout=8.0):
        end = time.time() + timeout
        while time.time() < end:
            value = cond()
            if value:
                return value
            time.sleep(0.1)
        return cond()

    def code_from(self, text):
        import re
        return re.search(r'\b(\d{6})\b', text).group(1)

    def auth_db(self):
        return sqlite3.connect(self.tmp / 'auth.sqlite')

    def notify_db(self):
        return sqlite3.connect(self.tmp / 'notify.sqlite')

    def trusted_login(self, phone, device):
        """Первый вход пользователя: устройств ещё нет, код приходит в SMS."""
        r = self.login(phone, device)
        assert r.status_code == 202, r.text
        aid = r.json()['attempt_id']
        sms = self.wait(lambda: self.sms_inbox(phone))
        r = self.a('POST', f'/auth/v1/attempts/{aid}/code', json={'code': self.code_from(sms[0]['body'])})
        assert r.status_code == 200, r.text
        self.age_codes(phone)
        return r.json()['session_token']

    def age_codes(self, phone, seconds=120):
        """Подготовка данных, отодвигает время прошлых кодов, чтобы не срабатывал интервал 60 с."""
        with self.notify_db() as c:
            for mid, created in c.execute("SELECT id, created_at FROM messages WHERE phone = ?", (phone,)).fetchall():
                from datetime import datetime, timedelta
                t = datetime.fromisoformat(created) - timedelta(seconds=seconds)
                c.execute('UPDATE messages SET created_at = ? WHERE id = ?', (t.isoformat(timespec='seconds'), mid))


@pytest.fixture
def stand(tmp_path):
    s = Stand(tmp_path)
    yield s
    s.stop()
