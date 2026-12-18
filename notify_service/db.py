"""Модуль уведомлений: база данных сообщений, устройств и очереди статусов."""
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS templates (
    code      TEXT PRIMARY KEY,
    category  TEXT NOT NULL,          -- security, hearing, news
    title     TEXT NOT NULL,
    body      TEXT NOT NULL,
    sms       INTEGER NOT NULL        -- 1, если допускается доставка через SMS
);
CREATE TABLE IF NOT EXISTS devices (
    token      TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL,
    platform   TEXT NOT NULL,
    name       TEXT NOT NULL,
    session_id TEXT NOT NULL,
    active     INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    attempt_id   INTEGER,
    user_id      INTEGER NOT NULL,
    phone        TEXT,
    template     TEXT NOT NULL,
    category     TEXT NOT NULL,
    params       TEXT,                -- подстановки, очищаются после отправки
    tokens       TEXT,                -- устройства-получатели через запятую
    channel      TEXT NOT NULL,
    status       TEXT NOT NULL,
    title        TEXT,
    text         TEXT,                -- текст для ленты, у кодов входа не хранится
    created_at   TEXT NOT NULL,
    sent_at      TEXT,
    delivered_at TEXT,
    error        TEXT
);
CREATE TABLE IF NOT EXISTS idempotency (
    key        TEXT PRIMARY KEY,
    kind       TEXT NOT NULL,
    ref        TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS outbox (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT NOT NULL,         -- status или device_event
    payload    TEXT NOT NULL,
    tries      INTEGER NOT NULL DEFAULT 0,
    next_try   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS preferences (
    user_id    INTEGER PRIMARY KEY,
    news       INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         TEXT NOT NULL,
    request_id TEXT,
    action     TEXT NOT NULL,
    ref        TEXT,
    result     TEXT NOT NULL
);
-- Эмуляторы внешних сервисов доставки на учебном стенде
CREATE TABLE IF NOT EXISTS emulator_push (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    token  TEXT NOT NULL,
    title  TEXT NOT NULL,
    body   TEXT NOT NULL,
    at     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS emulator_sms (
    id     INTEGER PRIMARY KEY AUTOINCREMENT,
    phone  TEXT NOT NULL,
    body   TEXT NOT NULL,
    at     TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS emulator_offline (
    token  TEXT PRIMARY KEY
);
"""

TEMPLATES = [
    ('login_code', 'security', 'Код входа',
     'Код для входа в приложение суда {code}. Никому не сообщайте этот код.', 1),
    ('new_login', 'security', 'Новый вход в аккаунт',
     'Выполнен вход с устройства {device}. Если это были не вы, обратитесь в канцелярию суда.', 0),
    ('hearing', 'hearing', 'Извещение о судебном заседании',
     'Судебное заседание по делу № {case} назначено на {date} в {time}, зал {room}.', 1),
    ('news', 'news', 'Информация суда', '{text}', 0),
]


def now():
    return datetime.now(timezone.utc)


def iso(dt=None):
    return (dt or now()).isoformat(timespec='seconds')


class Database:
    """Соединение SQLite с блокировкой, общее для запросов и фонового обработчика."""

    def __init__(self, path):
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.executescript(SCHEMA)
            for row in TEMPLATES:
                self.conn.execute('INSERT OR IGNORE INTO templates VALUES (?, ?, ?, ?, ?)', row)

    def one(self, sql, *args):
        with self.lock:
            return self.conn.execute(sql, args).fetchone()

    def all(self, sql, *args):
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def run(self, sql, *args):
        with self.lock:
            return self.conn.execute(sql, args)

    def audit(self, request_id, action, ref, result):
        self.run('INSERT INTO audit (at, request_id, action, ref, result) VALUES (?, ?, ?, ?, ?)',
                 iso(), request_id, action, str(ref), result)
