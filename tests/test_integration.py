"""Интеграционные тесты методом «чёрного ящика», сценарии ТС-01 … ТС-12 и НФТ-01."""
import json
import time
import uuid
from pathlib import Path

U1, U2 = '+79270000001', '+79270000002'
FACTS = {}


def note(key, **data):
    FACTS.setdefault(key, {}).update(data)
    out = Path('test-results'); out.mkdir(exist_ok=True)
    (out / 'facts.json').write_text(json.dumps(FACTS, ensure_ascii=False, indent=1), encoding='utf-8')


def test_tc01_login_new_device_push(stand):
    """ТС-01 Вход с нового устройства по коду из push."""
    stand.trusted_login(U1, 'tok-d1')
    r = stand.login(U1, 'tok-d2', 'Телефон iPhone')
    assert r.status_code == 202 and r.json()['channel'] == 'push'
    aid = r.json()['attempt_id']
    push = stand.wait(lambda: [p for p in stand.push_inbox('tok-d1') if p['title'] == 'Код входа'])
    assert push
    st = stand.wait(lambda: stand.a('GET', f'/auth/v1/attempts/{aid}').json()['status'] == 'delivered')
    assert st
    r = stand.a('POST', f'/auth/v1/attempts/{aid}/code', json={'code': stand.code_from(push[0]['body'])})
    assert r.status_code == 200
    token = r.json()['session_token']
    devices = stand.a('GET', '/auth/v1/devices', token=token).json()
    assert {d['token'] for d in devices} == {'tok-d1', 'tok-d2'}
    alert = stand.wait(lambda: [p for p in stand.push_inbox('tok-d1') if p['title'] == 'Новый вход в аккаунт'])
    assert alert and 'Телефон iPhone' in alert[0]['body']
    assert not [p for p in stand.push_inbox('tok-d2') if p['title'] == 'Новый вход в аккаунт']
    note('TC01', login=202, channel='push', confirm=r.status_code, devices=len(devices), alert=alert[0]['body'])


def test_tc02_sms_fallback(stand):
    """ТС-02 Доставка кода через SMS при недоставленном push."""
    stand.trusted_login(U1, 'tok-d1')
    stand.n('POST', '/emulator/devices/tok-d1/online', json={'online': False})
    sms_before = len(stand.sms_inbox(U1))
    r = stand.login(U1, 'tok-d2')
    aid = r.json()['attempt_id']
    assert r.json()['channel'] == 'push'
    sms = stand.wait(lambda: stand.sms_inbox(U1)[:len(stand.sms_inbox(U1)) - sms_before])
    assert sms
    state = stand.wait(lambda: (lambda s: s if s['status'] == 'delivered' else None)(stand.a('GET', f'/auth/v1/attempts/{aid}').json()))
    assert state['channel'] == 'sms'
    with stand.auth_db() as c:
        rows = c.execute('SELECT channel, status FROM delivery_statuses WHERE message_id = ? ORDER BY rowid',
                         (state['message_id'],)).fetchall()
    assert rows == [('push', 'failed'), ('sms', 'delivered')]
    r = stand.a('POST', f'/auth/v1/attempts/{aid}/code', json={'code': stand.code_from(sms[0]['body'])})
    assert r.status_code == 200
    note('TC02', statuses=rows, channel=state['channel'], confirm=r.status_code)


def test_tc03_idempotent_send(stand):
    """ТС-03 Повторная отправка запроса на код."""
    stand.trusted_login(U1, 'tok-d1')
    body = {'attempt_id': 999, 'user_id': 1, 'template': 'login_code', 'params': {'code': '123456'},
            'recipient': {'phone': U1}}
    r1 = stand.n('POST', '/notify/v1/messages', json=body, headers={'Idempotency-Key': 'K1'})
    r2 = stand.n('POST', '/notify/v1/messages', json=body, headers={'Idempotency-Key': 'K1'})
    assert r1.status_code == 201 and r2.status_code == 200
    assert r1.json()['message_id'] == r2.json()['message_id']
    time.sleep(1)
    codes = [p for p in stand.push_inbox('tok-d1') if '123456' in p['body']]
    assert len(codes) == 1
    note('TC03', first=r1.status_code, second=r2.status_code, same=True, delivered=len(codes))


def test_tc04_logout_unbind(stand):
    """ТС-04 Уведомления после выхода из аккаунта."""
    t1 = stand.trusted_login(U1, 'tok-d1')
    r = stand.login(U1, 'tok-d2')
    aid = r.json()['attempt_id']
    push = stand.wait(lambda: [p for p in stand.push_inbox('tok-d1') if p['title'] == 'Код входа'])
    stand.a('POST', f'/auth/v1/attempts/{aid}/code', json={'code': stand.code_from(push[0]['body'])})
    assert stand.a('POST', '/auth/v1/logout', token=t1).status_code == 200
    r = stand.n('POST', '/notify/v1/messages', headers={'Idempotency-Key': str(uuid.uuid4())}, json={
        'user_id': 1, 'template': 'hearing', 'params': {'case': '2-17/2027', 'date': '15.01.2027', 'time': '10:30', 'room': '3'},
        'recipient': {'phone': U1}})
    assert r.status_code == 201
    got_d2 = stand.wait(lambda: [p for p in stand.push_inbox('tok-d2') if '2-17/2027' in p['body']])
    assert got_d2
    assert not [p for p in stand.push_inbox('tok-d1') if '2-17/2027' in p['body']]
    r = stand.n('POST', '/notify/v1/devices', headers={'Idempotency-Key': str(uuid.uuid4())},
                json={'user_id': 2, 'token': 'tok-d2', 'platform': 'android', 'session_id': 'none'})
    assert r.status_code == 422
    note('TC04', logout=200, d1=0, d2=len(got_d2), bind_other=r.status_code)


def test_tc05_auth_unavailable(stand):
    """ТС-05 Передача статуса доставки при недоступном модуле авторизации."""
    stand.trusted_login(U1, 'tok-d1')
    stand.n('POST', '/emulator/devices/tok-d1/online', json={'online': False})
    r = stand.login(U1, 'tok-d2')
    aid = r.json()['attempt_id']
    stand.auth.stop()
    time.sleep(3.5)                                   # push не доставлен, код ушёл через SMS
    with stand.notify_db() as c:
        queued = c.execute("SELECT COUNT(*) FROM outbox WHERE kind = 'status'").fetchone()[0]
    assert queued >= 1
    stand.start_auth()
    empty = stand.wait(lambda: stand.notify_db().execute('SELECT COUNT(*) FROM outbox').fetchone()[0] == 0, 20)
    assert empty
    state = stand.a('GET', f'/auth/v1/attempts/{aid}').json()
    with stand.auth_db() as c:
        rows = c.execute('SELECT channel, status FROM delivery_statuses WHERE message_id = ?', (state['message_id'],)).fetchall()
    assert state['status'] == 'delivered' and sorted(rows) == [('push', 'failed'), ('sms', 'delivered')]
    note('TC05', queued=queued, final=state['status'], rows=len(rows))


def test_tc06_code_brute_force_and_expiry(stand):
    """ТС-06 Подбор кода и истёкший код."""
    r = stand.login(U1, 'tok-x')
    aid = r.json()['attempt_id']
    codes = [stand.a('POST', f'/auth/v1/attempts/{aid}/code', json={'code': '000000'}).status_code for _ in range(5)]
    assert codes == [400, 400, 400, 400, 423]
    blocked = stand.login(U1, 'tok-y')
    assert blocked.status_code == 423
    r = stand.login(U2, 'tok-z')
    aid2 = r.json()['attempt_id']
    with stand.auth_db() as c:
        c.execute("UPDATE attempts SET code_expires = '2000-01-01T00:00:00+00:00' WHERE id = ?", (aid2,))
    sms = stand.wait(lambda: stand.sms_inbox(U2))
    expired = stand.a('POST', f'/auth/v1/attempts/{aid2}/code', json={'code': stand.code_from(sms[0]['body'])})
    assert expired.status_code == 409 and expired.json()['code'] == 'EXPIRED'
    note('TC06', codes=codes, relogin=blocked.status_code, expired=expired.status_code)


def test_tc07_rate_limits(stand):
    """ТС-07 Ограничение частоты отправки кодов."""
    r = stand.login(U2, 'tok-a')
    aid = r.json()['attempt_id']
    early = stand.a('POST', f'/auth/v1/attempts/{aid}/resend')
    assert early.status_code == 429
    statuses = []
    for i in range(6):
        stand.age_codes(U2, 61)
        rr = stand.n('POST', '/notify/v1/messages', headers={'Idempotency-Key': f'L{i}'}, json={
            'user_id': 2, 'template': 'login_code', 'params': {'code': '111111'}, 'recipient': {'phone': U2}})
        statuses.append(rr.status_code)
    assert statuses == [201, 201, 201, 201, 429, 429]
    note('TC07', early=early.status_code, early_msg=early.json()['message'], statuses=statuses)


def test_tc08_code_not_stored(stand):
    """ТС-08 Код не сохраняется в истории и журналах."""
    stand.trusted_login(U1, 'tok-d1')
    r = stand.login(U1, 'tok-d2')
    push = stand.wait(lambda: [p for p in stand.push_inbox('tok-d1') if p['title'] == 'Код входа'])
    code = stand.code_from(push[0]['body'])
    time.sleep(0.5)
    with stand.notify_db() as c:
        dump = '\n'.join(str(row) for t in ('messages', 'audit', 'outbox', 'idempotency')
                         for row in c.execute(f'SELECT * FROM {t}').fetchall())
    with stand.auth_db() as c:
        dump += '\n'.join(str(row) for t in ('attempts', 'audit') for row in c.execute(f'SELECT * FROM {t}').fetchall())
    assert code not in dump
    feed = stand.n('GET', '/notify/v1/users/1/feed').json()
    assert all('Код входа' != f['title'] for f in feed)
    note('TC08', found=code in dump, feed=len(feed))


def test_tc09_preferences(stand):
    """ТС-09 Отключение информационных уведомлений."""
    stand.trusted_login(U1, 'tok-d1')
    off = stand.n('PUT', '/notify/v1/users/1/preferences', json={'news': False})
    assert off.status_code == 200 and off.json()['news'] is False
    news = stand.n('POST', '/notify/v1/messages', headers={'Idempotency-Key': 'N1'},
                   json={'user_id': 1, 'template': 'news', 'params': {'text': 'Изменён график приёма граждан'}})
    assert news.status_code == 409
    sec = stand.n('PUT', '/notify/v1/users/1/preferences', json={'security': False})
    assert sec.status_code == 400
    note('TC09', off=off.status_code, news=news.status_code, security=sec.status_code)


def test_tc10_service_token(stand):
    """ТС-10 Обращение без сервисного токена."""
    a = stand.n('GET', '/notify/v1/messages/1', token=None).status_code
    b = stand.n('GET', '/notify/v1/messages/1', token='wrong').status_code
    c = stand.a('POST', '/auth/v1/delivery-statuses', json={'message_id': 1, 'channel': 'push', 'status': 'delivered'}).status_code
    assert (a, b, c) == (401, 401, 401)
    note('TC10', no_token=a, wrong=b, auth_callback=c)


def test_tc11_trusted_device(stand):
    """ТС-11 Вход с доверенного устройства без кода."""
    stand.trusted_login(U1, 'tok-d1')
    before = len(stand.n('GET', '/emulator/push').json()) + len(stand.sms_inbox(U1))
    r = stand.login(U1, 'tok-d1')
    assert r.status_code == 200 and r.json()['status'] == 'confirmed'
    time.sleep(0.5)
    after = len(stand.n('GET', '/emulator/push').json()) + len(stand.sms_inbox(U1))
    assert after == before
    note('TC11', status=r.status_code, new_messages=after - before)


def test_tc12_hearing_notice(stand):
    """ТС-12 Извещение о судебном заседании."""
    stand.trusted_login(U1, 'tok-d1')
    params = {'case': '2-1234/2026', 'date': '15.01.2027', 'time': '10:30', 'room': '3'}
    r1 = stand.n('POST', '/notify/v1/messages', headers={'Idempotency-Key': 'H1'},
                 json={'user_id': 1, 'template': 'hearing', 'params': params, 'recipient': {'phone': U1}})
    r2 = stand.n('POST', '/notify/v1/messages', headers={'Idempotency-Key': 'H2'},
                 json={'user_id': 2, 'template': 'hearing', 'params': params, 'recipient': {'phone': U2}})
    assert (r1.status_code, r1.json()['channel']) == (201, 'push')
    assert (r2.status_code, r2.json()['channel']) == (201, 'sms')
    feed = stand.wait(lambda: stand.n('GET', '/notify/v1/users/1/feed').json())
    assert '2-1234/2026' in feed[0]['text']
    sms = stand.wait(lambda: [s for s in stand.sms_inbox(U2) if '2-1234/2026' in s['body']])
    assert sms
    note('TC12', u1=r1.json()['channel'], u2=r2.json()['channel'], text=feed[0]['text'])


def test_nfr01_performance(stand):
    """НФТ-01 Время ответа на запрос кода и время доставки push."""
    stand.trusted_login(U1, 'tok-d1')
    t0 = time.perf_counter()
    r = stand.login(U1, 'tok-p')
    resp = time.perf_counter() - t0
    assert r.status_code == 202 and resp < 1.0
    mid = stand.a('GET', f"/auth/v1/attempts/{r.json()['attempt_id']}").json()['message_id']
    t1 = time.perf_counter()
    stand.wait(lambda: stand.n('GET', f'/notify/v1/messages/{mid}').json()['status'] == 'delivered')
    deliver = time.perf_counter() - t1
    assert deliver < 10
    note('NFR01', response_ms=round(resp * 1000), deliver_ms=round(deliver * 1000))


def test_tc13_second_device_right_after_first(stand):
    """ТС-13 Вход со второго устройства сразу после входа с первого."""
    r = stand.login(U1, 'tok-d1')
    aid = r.json()['attempt_id']
    sms = stand.wait(lambda: stand.sms_inbox(U1))
    assert stand.a('POST', f'/auth/v1/attempts/{aid}/code', json={'code': stand.code_from(sms[0]['body'])}).status_code == 200
    r2 = stand.login(U1, 'tok-d2', 'Планшет')         # без подготовки данных, сразу после первого входа
    note('TC13', second=r2.status_code, body=r2.json())
    assert r2.status_code == 202 and r2.json()['channel'] == 'push'
    aid2 = r2.json()['attempt_id']
    early = stand.a('POST', f'/auth/v1/attempts/{aid2}/resend')
    assert early.status_code == 429
    note('TC13', resend=early.status_code)
