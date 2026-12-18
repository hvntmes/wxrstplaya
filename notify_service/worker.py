"""Модуль уведомлений: фоновая доставка сообщений и передача статусов в модуль авторизации."""
import json
import threading
import time
from datetime import datetime, timedelta

import requests

from .db import now, iso


class DeliveryWorker(threading.Thread):
    def __init__(self, db, push, sms, config):
        super().__init__(daemon=True)
        self.db = db
        self.push = push
        self.sms = sms
        self.cfg = config
        self.stopped = threading.Event()

    def run(self):
        while not self.stopped.is_set():
            try:
                self.tick()
            except Exception as exc:  # обработчик не должен останавливаться из-за одной ошибки
                print('[notify worker]', repr(exc))
            self.stopped.wait(self.cfg['WORKER_INTERVAL'])

    def stop(self):
        self.stopped.set()

    def tick(self):
        for msg in self.db.all("SELECT * FROM messages WHERE status IN ('queued', 'sent') ORDER BY id"):
            self.deliver(msg)
        self.flush_outbox()

    # ---------- доставка ----------
    def render(self, msg):
        tpl = self.db.one('SELECT * FROM templates WHERE code = ?', msg['template'])
        params = json.loads(msg['params'] or '{}')
        return tpl, tpl['title'], tpl['body'].format(**params)

    def deliver(self, msg):
        tpl, title, body = self.render(msg)
        if msg['channel'] == 'push':
            if msg['status'] == 'queued':
                results = {t: self.push.send(t, title, body) for t in (msg['tokens'] or '').split(',') if t}
                for token, res in results.items():
                    if res == 'invalid':
                        self.db.run('UPDATE devices SET active = 0 WHERE token = ?', token)
                        self.enqueue('device_event', {'token': token, 'event': 'invalid'})
                if 'delivered' in results.values():
                    return self.finish(msg, 'push', 'delivered', body)
                self.db.run("UPDATE messages SET status = 'sent', sent_at = ? WHERE id = ?", iso(), msg['id'])
                return
            # push отправлен, но не доставлен; ждём и переходим на SMS, ФТ-03
            sent_at = datetime.fromisoformat(msg['sent_at'])
            if now() - sent_at >= timedelta(seconds=self.cfg['SMS_FALLBACK_SECONDS']):
                self.report(msg, 'push', 'failed', 'push не доставлен')
                if tpl['sms'] and msg['phone']:
                    self.db.run("UPDATE messages SET channel = 'sms' WHERE id = ?", msg['id'])
                    res = self.sms.send(msg['phone'], body)
                    return self.finish(msg, 'sms', res, body)
                return self.finish(msg, 'push', 'failed', body)
        else:
            res = self.sms.send(msg['phone'], body)
            return self.finish(msg, 'sms', res, body)

    def finish(self, msg, channel, status, body):
        # ФТ-05, после отправки подстановки удаляются, текст с кодом не сохраняется
        keep_text = None if msg['template'] == 'login_code' else body
        self.db.run("""UPDATE messages SET status = ?, channel = ?, params = NULL, text = ?,
                       sent_at = COALESCE(sent_at, ?), delivered_at = ? WHERE id = ?""",
                    status, channel, keep_text, iso(), iso() if status == 'delivered' else None, msg['id'])
        self.report(msg, channel, status, None if status == 'delivered' else 'не доставлено')

    # ---------- статусы для модуля авторизации ----------
    def report(self, msg, channel, status, error):
        if msg['attempt_id'] is None:
            return
        self.enqueue('status', {
            'message_id': msg['id'], 'attempt_id': msg['attempt_id'], 'channel': channel,
            'status': status, 'error': error, 'at': iso(),
        })

    def enqueue(self, kind, payload):
        self.db.run('INSERT INTO outbox (kind, payload, next_try) VALUES (?, ?, ?)',
                    kind, json.dumps(payload, ensure_ascii=False), iso())

    def flush_outbox(self):
        for item in self.db.all('SELECT * FROM outbox WHERE next_try <= ? ORDER BY id', iso()):
            path = '/auth/v1/delivery-statuses' if item['kind'] == 'status' else '/auth/v1/device-events'
            try:
                r = requests.post(self.cfg['AUTH_URL'] + path, data=item['payload'].encode('utf-8'),
                                  headers={'Authorization': f"Bearer {self.cfg['AUTH_TOKEN']}",
                                           'Content-Type': 'application/json; charset=utf-8'},
                                  timeout=5)
                ok = r.status_code in (200, 201)
            except requests.RequestException:
                ok = False
            if ok:
                self.db.run('DELETE FROM outbox WHERE id = ?', item['id'])
            else:
                # НФТ-07, повтор с нарастающей паузой до 30 с
                delay = min(30, 2 ** item['tries'])
                self.db.run('UPDATE outbox SET tries = tries + 1, next_try = ? WHERE id = ?',
                            iso(now() + timedelta(seconds=delay)), item['id'])
