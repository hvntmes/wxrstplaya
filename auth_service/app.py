"""Модуль авторизации: программный интерфейс /auth/v1."""
import hashlib
import hmac
import os
import secrets
import uuid
from datetime import datetime, timedelta

from flask import Flask, g, jsonify, request
from werkzeug.security import check_password_hash

from .db import Database, now, iso
from .notify_client import NotifyClient, NotifyError, NotifyUnavailable

CODE_TTL = timedelta(minutes=5)          # ФТ-08
MAX_TRIES = 5
BLOCK_TIME = timedelta(minutes=15)
RESEND_INTERVAL = timedelta(seconds=60)  # НФТ-04


def error(status, code, message, **extra):
    resp = jsonify({'code': code, 'message': message, **extra})
    resp.status_code = status
    return resp


def create_app(config=None):
    app = Flask(__name__)
    app.json.ensure_ascii = False
    app.config.update(
        DB_PATH=os.environ.get('AUTH_DB', 'data/auth.sqlite'),
        SERVICE_TOKEN=os.environ.get('AUTH_TOKEN', 'dev-auth-token'),
        NOTIFY_URL=os.environ.get('NOTIFY_URL', 'http://127.0.0.1:5002'),
        NOTIFY_TOKEN=os.environ.get('NOTIFY_TOKEN', 'dev-notify-token'),
        CODE_SECRET=os.environ.get('CODE_SECRET', 'dev-code-secret'),
    )
    app.config.update(config or {})
    os.makedirs(os.path.dirname(app.config['DB_PATH']) or '.', exist_ok=True)
    db = Database(app.config['DB_PATH'])
    notify = NotifyClient(app.config['NOTIFY_URL'], app.config['NOTIFY_TOKEN'])
    app.extensions['auth'] = {'db': db, 'notify': notify}

    def code_hash(attempt_id, code):
        # НФТ-03, код хранится только в виде хэша
        return hmac.new(app.config['CODE_SECRET'].encode(), f'{attempt_id}:{code}'.encode(), hashlib.sha256).hexdigest()

    @app.before_request
    def before():
        g.request_id = request.headers.get('X-Request-Id') or str(uuid.uuid4())

    @app.after_request
    def after(resp):
        resp.headers['X-Request-Id'] = g.get('request_id', '')
        return resp

    def service_only():
        return request.headers.get('Authorization') == f"Bearer {app.config['SERVICE_TOKEN']}"

    def current_session():
        token = (request.headers.get('Authorization') or '').removeprefix('Bearer ')
        s = db.one('SELECT * FROM sessions WHERE token = ? AND active = 1', token)
        if not s:
            return None, None
        return s, db.one('SELECT id, phone, full_name, role FROM users WHERE id = ?', s['user_id'])

    def open_session(user, device_token, device_name, platform, attempt_id=None):
        sid = secrets.token_hex(24)
        db.run('INSERT INTO sessions (token, user_id, device_token, created_at) VALUES (?, ?, ?, ?)',
               sid, user['id'], device_token, iso())
        db.run("""INSERT INTO devices (token, user_id, name, platform, trusted, created_at) VALUES (?, ?, ?, ?, 1, ?)
                  ON CONFLICT(token) DO UPDATE SET user_id = excluded.user_id, trusted = 1, name = excluded.name""",
               device_token, user['id'], device_name, platform, iso())
        # ФТ-04, устройство привязывается к пользователю только действующей сессией
        notify.bind_device(user['id'], device_token, platform, device_name, sid,
                           key=f'bind-{sid}', request_id=g.request_id)
        return sid

    def send_code(attempt, user):
        code = f'{secrets.randbelow(10 ** 6):06d}'
        sends = attempt['sends'] + 1
        status, body = notify.send_code(attempt['id'], user['id'], user['phone'], code,
                                        key=f"attempt-{attempt['id']}-send-{sends}", request_id=g.request_id)
        db.run("""UPDATE attempts SET code_hash = ?, code_expires = ?, sends = ?, last_sent_at = ?,
                  message_id = ?, channel = ?, status = 'pending', tries = 0 WHERE id = ?""",
               code_hash(attempt['id'], code), iso(now() + CODE_TTL), sends, iso(), body['message_id'],
               body['channel'], attempt['id'])
        return body

    # ---------- вход ----------
    @app.post('/auth/v1/login')
    def login():
        data = request.get_json(silent=True) or {}
        user = db.one('SELECT * FROM users WHERE phone = ?', (data.get('phone') or '').strip())
        device = data.get('device_token')
        if not device:
            return error(400, 'VALIDATION', 'Не передан идентификатор устройства')
        if user and user['blocked_until'] and datetime.fromisoformat(user['blocked_until']) > now():
            return error(423, 'BLOCKED', 'Вход заблокирован на 15 минут после неверных кодов')
        if not user or not check_password_hash(user['password_hash'], data.get('password') or ''):
            db.audit(g.request_id, user['id'] if user else None, 'login', '401')
            return error(401, 'BAD_CREDENTIALS', 'Неверный номер телефона или пароль')

        name = data.get('device_name') or 'Устройство'
        platform = data.get('platform') or 'android'
        trusted = db.one('SELECT * FROM devices WHERE token = ? AND user_id = ? AND trusted = 1', device, user['id'])
        if trusted:
            sid = open_session(user, device, name, platform)
            db.audit(g.request_id, user['id'], 'login', '200 trusted')
            return {'status': 'confirmed', 'session_token': sid}

        cur = db.run("""INSERT INTO attempts (user_id, device_token, device_name, platform, status, created_at)
                        VALUES (?, ?, ?, ?, 'pending', ?)""", user['id'], device, name, platform, iso())
        attempt = db.one('SELECT * FROM attempts WHERE id = ?', cur.lastrowid)
        try:
            body = send_code(attempt, user)
        except NotifyError as exc:
            return error(exc.status, exc.code, str(exc))
        except NotifyUnavailable as exc:
            return error(503, 'NOTIFY_UNAVAILABLE', exc.message, attempt_id=attempt['id'])
        db.audit(g.request_id, user['id'], 'login', '202 code')
        return {'status': 'code_required', 'attempt_id': attempt['id'], 'channel': body['channel']}, 202

    @app.post('/auth/v1/attempts/<int:aid>/resend')
    def resend(aid):
        attempt = db.one('SELECT * FROM attempts WHERE id = ?', aid)
        if not attempt:
            return error(404, 'NOT_FOUND', 'Попытка входа не найдена')
        if attempt['status'] not in ('pending', 'delivered'):
            return error(409, 'WRONG_STATUS', 'Попытка входа уже завершена')
        if now() - datetime.fromisoformat(attempt['last_sent_at']) < RESEND_INTERVAL:
            return error(429, 'TOO_EARLY', 'Повторный код можно запросить через 60 секунд')
        user = db.one('SELECT * FROM users WHERE id = ?', attempt['user_id'])
        try:
            body = send_code(attempt, user)
        except NotifyError as exc:
            return error(exc.status, exc.code, str(exc))
        except NotifyUnavailable as exc:
            return error(503, 'NOTIFY_UNAVAILABLE', exc.message)
        return {'attempt_id': aid, 'channel': body['channel']}

    @app.post('/auth/v1/attempts/<int:aid>/code')
    def confirm(aid):
        attempt = db.one('SELECT * FROM attempts WHERE id = ?', aid)
        if not attempt:
            return error(404, 'NOT_FOUND', 'Попытка входа не найдена')
        if attempt['status'] not in ('pending', 'delivered'):
            return error(409, 'WRONG_STATUS', 'Попытка входа уже завершена или заблокирована')
        if datetime.fromisoformat(attempt['code_expires']) < now():
            db.run("UPDATE attempts SET status = 'expired' WHERE id = ?", aid)
            return error(409, 'EXPIRED', 'Срок действия кода истёк, запросите новый')
        code = str((request.get_json(silent=True) or {}).get('code', '')).strip()
        if not hmac.compare_digest(code_hash(aid, code), attempt['code_hash'] or ''):
            tries = attempt['tries'] + 1
            if tries >= MAX_TRIES:
                db.run("UPDATE attempts SET tries = ?, status = 'blocked' WHERE id = ?", tries, aid)
                db.run('UPDATE users SET blocked_until = ? WHERE id = ?', iso(now() + BLOCK_TIME), attempt['user_id'])
                db.audit(g.request_id, attempt['user_id'], 'code', '423')
                return error(423, 'BLOCKED', 'Превышено число попыток, вход заблокирован на 15 минут')
            db.run('UPDATE attempts SET tries = ? WHERE id = ?', tries, aid)
            return error(400, 'BAD_CODE', f'Неверный код, осталось попыток {MAX_TRIES - tries}')

        user = db.one('SELECT * FROM users WHERE id = ?', attempt['user_id'])
        db.run("UPDATE attempts SET status = 'confirmed', code_hash = NULL WHERE id = ?", aid)
        try:
            sid = open_session(user, attempt['device_token'], attempt['device_name'], attempt['platform'])
            # ФТ-07, уведомление о входе на остальные устройства
            notify.security_alert(user['id'], attempt['device_name'], attempt['device_token'], request_id=g.request_id)
        except NotifyError as exc:
            return error(exc.status, exc.code, str(exc))
        except NotifyUnavailable as exc:
            return error(503, 'NOTIFY_UNAVAILABLE', exc.message)
        db.audit(g.request_id, user['id'], 'code', '200')
        return {'status': 'confirmed', 'session_token': sid}

    @app.get('/auth/v1/attempts/<int:aid>')
    def attempt_state(aid):
        a = db.one('SELECT id, status, channel, message_id, tries, code_expires FROM attempts WHERE id = ?', aid)
        if not a:
            return error(404, 'NOT_FOUND', 'Попытка входа не найдена')
        return dict(a)

    # ---------- сессия ----------
    @app.get('/auth/v1/me')
    def me():
        s, user = current_session()
        if not s:
            return error(401, 'UNAUTHORIZED', 'Требуется вход')
        return {**dict(user), 'device_token': s['device_token']}

    @app.get('/auth/v1/devices')
    def devices():
        s, user = current_session()
        if not s:
            return error(401, 'UNAUTHORIZED', 'Требуется вход')
        rows = db.all('SELECT token, name, platform, created_at FROM devices WHERE user_id = ? AND trusted = 1', user['id'])
        return jsonify([{**dict(r), 'current': r['token'] == s['device_token']} for r in rows])

    @app.post('/auth/v1/logout')
    def logout():
        s, user = current_session()
        if not s:
            return error(401, 'UNAUTHORIZED', 'Требуется вход')
        db.run('UPDATE sessions SET active = 0 WHERE token = ?', s['token'])
        db.run('UPDATE devices SET trusted = 0 WHERE token = ?', s['device_token'])
        try:
            notify.unbind_device(s['device_token'], request_id=g.request_id)
        except NotifyUnavailable:
            pass
        db.audit(g.request_id, user['id'], 'logout', '200')
        return {'status': 'logged_out'}

    @app.get('/auth/v1/users')
    def users():
        s, user = current_session()
        if not s or user['role'] not in ('secretary', 'support'):
            return error(403, 'FORBIDDEN', 'Недостаточно прав')
        rows = db.all("SELECT id, phone, full_name, role, blocked_until FROM users ORDER BY full_name")
        return jsonify([dict(r) for r in rows])

    @app.post('/auth/v1/users/<int:uid>/unblock')
    def unblock(uid):
        s, user = current_session()
        if not s or user['role'] != 'support':
            return error(403, 'FORBIDDEN', 'Недостаточно прав')
        db.run('UPDATE users SET blocked_until = NULL WHERE id = ?', uid)
        db.audit(g.request_id, uid, 'unblock', '200')
        return {'user_id': uid, 'blocked': False}

    # ---------- обратные вызовы модуля уведомлений ----------
    @app.post('/auth/v1/delivery-statuses')
    def delivery_status():
        if not service_only():
            return error(401, 'UNAUTHORIZED', 'Отсутствует или недействителен сервисный токен')
        d = request.get_json(silent=True) or {}
        try:
            db.run('INSERT INTO delivery_statuses (message_id, channel, status, at) VALUES (?, ?, ?, ?)',
                   d['message_id'], d['channel'], d['status'], d.get('at') or iso())
        except KeyError:
            return error(400, 'VALIDATION', 'Не хватает полей статуса')
        except Exception:
            return {'accepted': True, 'repeat': True}, 200      # повторно присланный статус
        if d['status'] == 'delivered':
            db.run("""UPDATE attempts SET status = 'delivered', channel = ?
                      WHERE message_id = ? AND status = 'pending'""", d['channel'], d['message_id'])
        return {'accepted': True}, 201

    @app.post('/auth/v1/device-events')
    def device_event():
        if not service_only():
            return error(401, 'UNAUTHORIZED', 'Отсутствует или недействителен сервисный токен')
        d = request.get_json(silent=True) or {}
        db.run('UPDATE devices SET trusted = 0 WHERE token = ?', d.get('token', ''))
        return {'accepted': True}, 201

    return app


if __name__ == '__main__':
    create_app().run(port=int(os.environ.get('AUTH_PORT', 5001)))
