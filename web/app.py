"""Мобильное веб-приложение на Flask: вход с подтверждением кодом, лента извещений, устройства."""
import os
import uuid
from datetime import datetime
from zoneinfo import ZoneInfo

import requests
from flask import Flask, flash, redirect, render_template, request, session, url_for

PLATFORMS = (('Android', 'android'), ('iPhone', 'ios'), ('iPad', 'ios'))


def create_app(config=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get('WEB_SECRET', 'dev-web-secret'),
        AUTH_URL=os.environ.get('AUTH_URL', 'http://127.0.0.1:5001'),
        NOTIFY_URL=os.environ.get('NOTIFY_URL', 'http://127.0.0.1:5002'),
        NOTIFY_TOKEN=os.environ.get('NOTIFY_TOKEN', 'dev-notify-token'),
        APP_TZ=os.environ.get('APP_TZ', 'Asia/Yekaterinburg'),   # Оренбургская область, UTC+5
    )
    app.config.update(config or {})

    @app.template_filter('local')
    def local_time(value):
        # дефект Д-02, время хранится в UTC и выводится в часовом поясе суда
        if not value:
            return ''
        return datetime.fromisoformat(value).astimezone(ZoneInfo(app.config['APP_TZ'])).strftime('%d.%m.%Y %H:%M')

    # ---------- обращения к модулям ----------
    def auth(method, path, json=None):
        headers = {}
        if session.get('token'):
            headers['Authorization'] = f"Bearer {session['token']}"
        try:
            r = requests.request(method, app.config['AUTH_URL'] + path, json=json, headers=headers, timeout=10)
        except requests.RequestException:
            return 503, {'message': 'Сервер авторизации недоступен, попробуйте позже'}
        return r.status_code, (r.json() if r.content else {})

    def notify(method, path, json=None, key=None):
        headers = {'Authorization': f"Bearer {app.config['NOTIFY_TOKEN']}"}
        if key:
            headers['Idempotency-Key'] = key
        try:
            r = requests.request(method, app.config['NOTIFY_URL'] + path, json=json, headers=headers, timeout=10)
        except requests.RequestException:
            return 503, {'message': 'Сервис уведомлений недоступен, попробуйте позже'}
        return r.status_code, (r.json() if r.content else {})

    def device():
        """Идентификатор устройства хранится в cookie и играет роль push-токена на стенде."""
        token = request.cookies.get('device_id') or f'web-{uuid.uuid4().hex[:16]}'
        ua = request.headers.get('User-Agent', '')
        name, platform = 'Браузер на компьютере', 'web'
        for key, plat in PLATFORMS:
            if key in ua:
                name, platform = f'Телефон {key}', plat
                break
        return token, name, platform

    @app.after_request
    def keep_device(resp):
        if not request.cookies.get('device_id'):
            resp.set_cookie('device_id', device()[0], max_age=3600 * 24 * 365, samesite='Lax')
        return resp

    def current_user():
        if not session.get('token'):
            return None
        status, me = auth('GET', '/auth/v1/me')
        if status != 200:
            session.pop('token', None)
            session.pop('me', None)
            return None
        session['me'] = me
        return me

    @app.context_processor
    def inject():
        return {'me': session.get('me')}

    # ---------- вход ----------
    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            token, name, platform = device()
            status, body = auth('POST', '/auth/v1/login', {
                'phone': request.form.get('phone', ''), 'password': request.form.get('password', ''),
                'device_token': request.form.get('device_token') or token, 'device_name': name, 'platform': platform,
            })
            if status == 200:
                session['token'] = body['session_token']
                return redirect(url_for('feed'))
            if status == 202:
                session['attempt'] = body['attempt_id']
                session['channel'] = body['channel']
                return redirect(url_for('code'))
            flash(body.get('message', 'Ошибка входа'), 'error')
        return render_template('login.html')

    @app.route('/code', methods=['GET', 'POST'])
    def code():
        aid = session.get('attempt')
        if not aid:
            return redirect(url_for('login'))
        if request.method == 'POST':
            status, body = auth('POST', f'/auth/v1/attempts/{aid}/code', {'code': request.form.get('code', '')})
            if status == 200:
                session.pop('attempt', None)
                session['token'] = body['session_token']
                return redirect(url_for('feed'))
            flash(body.get('message', 'Ошибка проверки кода'), 'error')
            if status in (409, 423):
                session.pop('attempt', None)
                return redirect(url_for('login'))
        _, state = auth('GET', f'/auth/v1/attempts/{aid}')
        return render_template('code.html', state=state, channel=session.get('channel'))

    @app.post('/code/resend')
    def resend():
        aid = session.get('attempt')
        status, body = auth('POST', f'/auth/v1/attempts/{aid}/resend')
        if status == 200:
            session['channel'] = body['channel']
            flash('Новый код отправлен', 'ok')
        else:
            flash(body.get('message', 'Не удалось отправить код'), 'error')
        return redirect(url_for('code'))

    @app.post('/logout')
    def logout():
        auth('POST', '/auth/v1/logout')
        session.clear()
        return redirect(url_for('login'))

    # ---------- разделы приложения ----------
    @app.get('/')
    def feed():
        me = current_user()
        if not me:
            return redirect(url_for('login'))
        status, items = notify('GET', f"/notify/v1/users/{me['id']}/feed")
        return render_template('feed.html', items=items if status == 200 else [], unavailable=status != 200)

    @app.get('/devices')
    def devices():
        me = current_user()
        if not me:
            return redirect(url_for('login'))
        _, items = auth('GET', '/auth/v1/devices')
        return render_template('devices.html', items=items)

    @app.route('/settings', methods=['GET', 'POST'])
    def settings():
        me = current_user()
        if not me:
            return redirect(url_for('login'))
        if request.method == 'POST':
            status, body = notify('PUT', f"/notify/v1/users/{me['id']}/preferences",
                                  {'news': request.form.get('news') == 'on'})
            flash('Настройки сохранены' if status == 200 else body.get('message', 'Ошибка'), 'ok' if status == 200 else 'error')
        _, prefs = notify('GET', f"/notify/v1/users/{me['id']}/preferences")
        return render_template('settings.html', prefs=prefs)

    @app.route('/hearing', methods=['GET', 'POST'])
    def hearing():
        me = current_user()
        if not me or me['role'] != 'secretary':
            return redirect(url_for('feed'))
        _, users = auth('GET', '/auth/v1/users')
        participants = [u for u in users if u['role'] == 'participant']
        if request.method == 'POST':
            user = next((u for u in participants if str(u['id']) == request.form.get('user_id')), None)
            params = {k: request.form.get(k, '').strip() for k in ('case', 'date', 'time', 'room')}
            if not user or not all(params.values()):
                flash('Заполните все поля извещения', 'error')
            elif not valid_hearing_time(params['date'], params['time']):
                # дефект Д-03, дата и время заседания проверяются до отправки участнику
                flash('Укажите будущую дату в формате ДД.ММ.ГГГГ и время в формате ЧЧ:ММ', 'error')
            else:
                status, body = notify('POST', '/notify/v1/messages', {
                    'user_id': user['id'], 'template': 'hearing', 'params': params,
                    'recipient': {'phone': user['phone']},
                }, key=request.form.get('form_key'))
                if status in (200, 201):
                    how = 'push-уведомлением' if body['channel'] == 'push' else 'в SMS'
                    flash(f'Извещение отправлено участнику {how}', 'ok')
                    return redirect(url_for('hearing'))
                flash(body.get('message', 'Не удалось отправить извещение'), 'error')
        # при ошибке введённые значения остаются в форме
        values = request.form if request.method == 'POST' else {}
        return render_template('hearing.html', participants=participants, form_key=uuid.uuid4().hex, values=values)

    def valid_hearing_time(date, time):
        try:
            moment = datetime.strptime(f'{date} {time}', '%d.%m.%Y %H:%M')
        except ValueError:
            return False
        return moment.replace(tzinfo=ZoneInfo(app.config['APP_TZ'])) > datetime.now(ZoneInfo(app.config['APP_TZ']))

    # ---------- эмулятор телефона для учебного стенда ----------
    @app.route('/emulator', methods=['GET', 'POST'])
    def emulator():
        if request.method == 'POST':
            notify('POST', f"/emulator/devices/{request.form['token']}/online", {'online': request.form.get('online') == '1'})
            return redirect(url_for('emulator'))
        _, push = notify('GET', '/emulator/push')
        _, sms = notify('GET', '/emulator/sms')
        return render_template('emulator.html', push=push, sms=sms, my_token=device()[0])

    return app


if __name__ == '__main__':
    create_app().run(port=int(os.environ.get('WEB_PORT', 5000)))
