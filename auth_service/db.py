"""Модуль авторизации: учётные записи, попытки входа, сессии и устройства."""
import sqlite3
import threading
from datetime import datetime, timezone

from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    phone         TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name     TEXT NOT NULL,
    role          TEXT NOT NULL,          -- participant, secretary, support
    blocked_until TEXT
);
CREATE TABLE IF NOT EXISTS attempts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id       INTEGER NOT NULL REFERENCES users(id),
    device_token  TEXT NOT NULL,
    device_name   TEXT NOT NULL,
    platform      TEXT NOT NULL,
    status        TEXT NOT NULL,          -- pending, delivered, confirmed, blocked, expired
    code_hash     TEXT,
    code_expires  TEXT,
    tries         INTEGER NOT NULL DEFAULT 0,
    sends         INTEGER NOT NULL DEFAULT 0,
    message_id    INTEGER,
    channel       TEXT,
    created_at    TEXT NOT NULL,
    last_sent_at  TEXT
);
CREATE TABLE IF NOT EXISTS sessions (
    token        TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id),
    device_token TEXT NOT NULL,
    active       INTEGER NOT NULL DEFAULT 1,
    created_at   TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS devices (
    token      TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    name       TEXT NOT NULL,
    platform   TEXT NOT NULL,
    trusted    INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS delivery_statuses (
    message_id INTEGER NOT NULL,
    channel    TEXT NOT NULL,
    status     TEXT NOT NULL,
    at         TEXT NOT NULL,
    PRIMARY KEY (message_id, channel, status)
);
CREATE TABLE IF NOT EXISTS audit (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         TEXT NOT NULL,
    request_id TEXT,
    user_id    INTEGER,
    action     TEXT NOT NULL,
    result     TEXT NOT NULL
);
"""

SEED_USERS = [
    ('+79270000001', 'Иванов Сергей Петрович', 'participant'),
    ('+79270000002', 'Петрова Анна Викторовна', 'participant'),
    ('+79270000010', 'Смирнова Елена Игоревна', 'secretary'),
    ('+79270000020', 'Кузнецов Дмитрий Олегович', 'support'),
]


def now():
    return datetime.now(timezone.utc)


def iso(dt=None):
    return (dt or now()).isoformat(timespec='seconds')


class Database:
    def __init__(self, path, seed_password='court2026'):
        self.conn = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.conn.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.conn.executescript(SCHEMA)
            if not self.conn.execute('SELECT COUNT(*) FROM users').fetchone()[0]:
                for phone, name, role in SEED_USERS:
                    self.conn.execute('INSERT INTO users (phone, password_hash, full_name, role) VALUES (?, ?, ?, ?)',
                                      (phone, generate_password_hash(seed_password), name, role))

    def one(self, sql, *args):
        with self.lock:
            return self.conn.execute(sql, args).fetchone()

    def all(self, sql, *args):
        with self.lock:
            return self.conn.execute(sql, args).fetchall()

    def run(self, sql, *args):
        with self.lock:
            return self.conn.execute(sql, args)

    def audit(self, request_id, user_id, action, result):
        self.run('INSERT INTO audit (at, request_id, user_id, action, result) VALUES (?, ?, ?, ?, ?)',
                 iso(), request_id, user_id, action, result)
