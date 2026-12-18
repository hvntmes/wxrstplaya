"""Модуль уведомлений: программный интерфейс /notify/v1."""
import json
import os
import uuid
from datetime import datetime, timedelta

from flask import Flask, g, jsonify, request

from .db import Database, now, iso
from .gateways import PushGateway, SmsGateway
from .worker import DeliveryWorker

CODE_LIMIT_PER_HOUR = 5        # НФТ-04
CODE_INTERVAL_SECONDS = 60


def error(status, code, message, **extra):
    resp = jsonify({'code': code, 'message': message, **extra})
    resp.status_code = status
    return resp


def create_app(config=None, start_worker=True):
    app = Flask(__name__)
    app.json.ensure_ascii = False
    app.config.update(
        DB_PATH=os.environ.get('NOTIFY_DB', 'data/notify.sqlite'),
        SERVICE_TOKEN=os.environ.get('NOTIFY_TOKEN', 'dev-notify-token'),
        AUTH_URL=os.environ.get('AUTH_URL', 'http://127.0.0.1:5001'),
        AUTH_TOKEN=os.environ.get('AUTH_TOKEN', 'dev-auth-token'),
        SMS_FALLBACK_SECONDS=int(os.environ.get('SMS_FALLBACK_SECONDS', 30)),
        WORKER_INTERVAL=0.5,
    )
    app.config.update(config or {})
    os.makedirs(os.path.dirname(app.config['DB_PATH']) or '.', exist_ok=True)
    db = Database(app.config['DB_PATH'])
    push, sms = PushGateway(db), SmsGateway(db)
    worker = DeliveryWorker(db, push, sms, app.config)
    app.extensions['notify'] = {'db': db, 'worker': worker}
    if start_worker:
        worker.start()

    @app.before_request
    def check_token():
        g.request_id = request.headers.get('X-Request-Id') or str(uuid.uuid4())
        if request.path == '/notify/v1/health':
            return None
        if request.headers.get('Authorization') != f"Bearer {app.config['SERVICE_TOKEN']}":
            return error(401, 'UNAUTHORIZED', 'Отсутствует или недействителен сервисный токен')

    @app.after_request
    def add_request_id(resp):
        resp.headers['X-Request-Id'] = g.get('request_id', '')
        return resp

    @app.get('/notify/v1/health')
    def health():
        return {'status': 'ok'}

    def message_json(m):
        return {
            'message_id': m['id'], 'attempt_id': m['attempt_id'], 'user_id': m['user_id'],
            'template': m['template'], 'channel': m['channel'], 'status': m['status'],
            'created_at': m['created_at'], 'delivered_at': m['delivered_at'], 'error': m['error'],
        }

    def active_tokens(user_id, exclude=None):
        rows = db.all('SELECT token FROM devices WHERE user_id = ? AND active = 1', user_id)
        return [r['token'] for r in rows if r['token'] != exclude]

    # ---------- сообщения ----------
    @app.post('/notify/v1/messages')
    def create_message():
        key = request.headers.get('Idempotency-Key')
        if not key:
            return error(400, 'NO_IDEMPOTENCY_KEY', 'Не передан заголовок Idempotency-Key')
        known = db.one("SELECT ref FROM idempotency WHERE key = ? AND kind = 'message'", key)
        if known:
            db.audit(g.request_id, 'message', known['ref'], '200 repeat')
            return message_json(db.one('SELECT * FROM messages WHERE id = ?', int(known['ref']))), 200

        data = request.get_json(silent=True) or {}
        tpl = db.one('SELECT * FROM templates WHERE code = ?', data.get('template', ''))
        user_id = data.get('user_id')
        params = data.get('params') or {}
        phone = (data.get('recipient') or {}).get('phone')
        if not tpl or not isinstance(user_id, int):
            return error(400, 'VALIDATION', 'Не указан пользователь или неизвестный шаблон')
        try:
            tpl['body'].format(**params)
        except KeyError as exc:
            return error(400, 'VALIDATION', f'Не хватает подстановки {exc.args[0]}')

        if tpl['code'] == 'login_code':
            # НФТ-04, не чаще одного кода в 60 с и не более 5 кодов в час на номер
            hour_ago = iso(now() - timedelta(hours=1))
            sent = db.all("SELECT created_at, attempt_id FROM messages WHERE template = 'login_code' AND phone = ? "
                          "AND created_at > ? ORDER BY created_at DESC", phone, hour_ago)
            if len(sent) >= CODE_LIMIT_PER_HOUR:
                return error(429, 'RATE_LIMIT', 'Превышен лимит отправки кодов на номер', retry_after=3600)
            # дефект Д-01, интервал 60 с действует для повторной отправки в той же попытке входа
            same = [m for m in sent if m['attempt_id'] == data.get('attempt_id')]
            if same and (now() - datetime.fromisoformat(same[0]['created_at'])).total_seconds() < CODE_INTERVAL_SECONDS:
                return error(429, 'RATE_LIMIT', 'Повторный код можно запросить через 60 с', retry_after=60)

        if tpl['category'] == 'news':
            pref = db.one('SELECT news FROM preferences WHERE user_id = ?', user_id)
            if pref and not pref['news']:
                return error(409, 'DISABLED', 'Пользователь отключил информационные уведомления')

        tokens = active_tokens(user_id, exclude=data.get('exclude_token'))
        if tokens:
            channel = 'push'
        elif tpl['sms'] and phone:
            channel = 'sms'
        else:
            return error(404, 'NO_DEVICE', 'У пользователя нет устройств для доставки')

        cur = db.run("""INSERT INTO messages (attempt_id, user_id, phone, template, category, params, tokens,
                        channel, status, title, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'queued', ?, ?)""",
                     data.get('attempt_id'), user_id, phone, tpl['code'], tpl['category'],
                     json.dumps(params, ensure_ascii=False), ','.join(tokens), channel, tpl['title'], iso())
        mid = cur.lastrowid
        db.run("INSERT INTO idempotency (key, kind, ref) VALUES (?, 'message', ?)", key, str(mid))
        db.audit(g.request_id, 'message', mid, f"201 {tpl['code']}")
        return message_json(db.one('SELECT * FROM messages WHERE id = ?', mid)), 201

    @app.get('/notify/v1/messages/<int:mid>')
    def get_message(mid):
        m = db.one('SELECT * FROM messages WHERE id = ?', mid)
        if not m:
            return error(404, 'NOT_FOUND', 'Сообщение не найдено')
        return message_json(m)

    @app.post('/notify/v1/security-alerts')
    def security_alert():
        data = request.get_json(silent=True) or {}
        user_id = data.get('user_id')
        tokens = active_tokens(user_id, exclude=data.get('exclude_token'))
        if not tokens:
            return {'sent': 0}, 200
        body = {'device': data.get('device_name', 'неизвестное устройство')}
        cur = db.run("""INSERT INTO messages (user_id, template, category, params, tokens, channel, status,
                        title, created_at) VALUES (?, 'new_login', 'security', ?, ?, 'push', 'queued',
                        'Новый вход в аккаунт', ?)""",
                     user_id, json.dumps(body, ensure_ascii=False), ','.join(tokens), iso())
        db.audit(g.request_id, 'security_alert', cur.lastrowid, '201')
        return {'message_id': cur.lastrowid, 'sent': len(tokens)}, 201

    # ---------- устройства ----------
    @app.post('/notify/v1/devices')
    def bind_device():
        key = request.headers.get('Idempotency-Key')
        if not key:
            return error(400, 'NO_IDEMPOTENCY_KEY', 'Не передан заголовок Idempotency-Key')
        data = request.get_json(silent=True) or {}
        token, user_id = data.get('token'), data.get('user_id')
        if not token or not isinstance(user_id, int) or not data.get('session_id'):
            return error(400, 'VALIDATION', 'Не указаны токен, пользователь или сессия')
        dev = db.one('SELECT * FROM devices WHERE token = ?', token)
        if db.one("SELECT 1 FROM idempotency WHERE key = ? AND kind = 'device'", key):
            return device_json(dev), 200
        if dev and dev['active'] and dev['user_id'] != user_id:
            db.audit(g.request_id, 'bind', token[:8], '422')
            return error(422, 'TOKEN_OWNED', 'Push-токен привязан к другому пользователю')
        db.run("""INSERT INTO devices (token, user_id, platform, name, session_id, active, created_at)
                  VALUES (?, ?, ?, ?, ?, 1, ?) ON CONFLICT(token) DO UPDATE SET user_id = excluded.user_id,
                  platform = excluded.platform, name = excluded.name, session_id = excluded.session_id,
                  active = 1""",
               token, user_id, data.get('platform', 'android'), data.get('name', 'Устройство'),
               data['session_id'], iso())
        db.run("INSERT INTO idempotency (key, kind, ref) VALUES (?, 'device', ?)", key, token)
        db.audit(g.request_id, 'bind', token[:8], '201')
        return device_json(db.one('SELECT * FROM devices WHERE token = ?', token)), 201

    def device_json(d):
        return {'token': d['token'], 'user_id': d['user_id'], 'platform': d['platform'],
                'name': d['name'], 'active': bool(d['active'])}

    @app.delete('/notify/v1/devices/<token>')
    def unbind_device(token):
        dev = db.one('SELECT * FROM devices WHERE token = ?', token)
        if not dev:
            return error(404, 'NOT_FOUND', 'Устройство не найдено')
        db.run('UPDATE devices SET active = 0 WHERE token = ?', token)
        db.audit(g.request_id, 'unbind', token[:8], '200')
        return {'token': token, 'active': False}

    # ---------- лента и настройки для приложения ----------
    @app.get('/notify/v1/users/<int:user_id>/feed')
    def feed(user_id):
        rows = db.all("""SELECT * FROM messages WHERE user_id = ? AND template != 'login_code'
                         AND status = 'delivered' ORDER BY id DESC LIMIT 50""", user_id)
        return jsonify([{'id': r['id'], 'category': r['category'], 'title': r['title'], 'text': r['text'],
                         'channel': r['channel'], 'delivered_at': r['delivered_at']} for r in rows])

    @app.get('/notify/v1/users/<int:user_id>/preferences')
    def get_prefs(user_id):
        p = db.one('SELECT news FROM preferences WHERE user_id = ?', user_id)
        return {'security': True, 'hearing': True, 'news': bool(p['news']) if p else True}

    @app.put('/notify/v1/users/<int:user_id>/preferences')
    def set_prefs(user_id):
        data = request.get_json(silent=True) or {}
        if data.get('security') is False or data.get('hearing') is False:
            return error(400, 'VALIDATION', 'Уведомления безопасности и извещения о заседаниях отключить нельзя')
        db.run('INSERT INTO preferences (user_id, news) VALUES (?, ?) ON CONFLICT(user_id) DO UPDATE SET news = excluded.news',
               user_id, 1 if data.get('news', True) else 0)
        return get_prefs(user_id)

    # ---------- эмулятор сервисов доставки, только для стенда ----------
    @app.get('/emulator/push')
    def emu_push():
        return jsonify([dict(r) for r in db.all('SELECT * FROM emulator_push ORDER BY id DESC LIMIT 100')])

    @app.get('/emulator/sms')
    def emu_sms():
        return jsonify([dict(r) for r in db.all('SELECT * FROM emulator_sms ORDER BY id DESC LIMIT 100')])

    @app.post('/emulator/devices/<token>/online')
    def emu_online(token):
        online = (request.get_json(silent=True) or {}).get('online', True)
        if online:
            db.run('DELETE FROM emulator_offline WHERE token = ?', token)
        else:
            db.run('INSERT OR IGNORE INTO emulator_offline (token) VALUES (?)', token)
        return {'token': token, 'online': online}

    return app


if __name__ == '__main__':
    create_app().run(port=int(os.environ.get('NOTIFY_PORT', 5002)))
