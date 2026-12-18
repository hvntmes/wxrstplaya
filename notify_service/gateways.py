"""Модуль уведомлений: адаптеры сервисов доставки.

На учебном стенде вместо Firebase Cloud Messaging и SMS-шлюза работают эмуляторы,
которые записывают сообщения в таблицы emulator_push и emulator_sms.
"""
from .db import iso


class PushGateway:
    def __init__(self, db):
        self.db = db

    def send(self, token, title, body):
        """Возвращает delivered, offline или invalid."""
        if token.startswith('invalid-'):
            return 'invalid'
        if self.db.one('SELECT 1 FROM emulator_offline WHERE token = ?', token):
            return 'offline'
        self.db.run('INSERT INTO emulator_push (token, title, body, at) VALUES (?, ?, ?, ?)',
                    token, title, body, iso())
        return 'delivered'


class SmsGateway:
    def __init__(self, db):
        self.db = db

    def send(self, phone, body):
        if not phone:
            return 'failed'
        self.db.run('INSERT INTO emulator_sms (phone, body, at) VALUES (?, ?, ?)', phone, body, iso())
        return 'delivered'
