"""Модуль авторизации: клиент программного интерфейса модуля уведомлений."""
import time
import uuid

import requests


class NotifyUnavailable(Exception):
    status = 503
    message = 'Сервис уведомлений временно недоступен, повторите попытку позже'


class NotifyError(Exception):
    def __init__(self, status, body):
        super().__init__(body.get('message', f'Ошибка модуля уведомлений {status}'))
        self.status = status
        self.code = body.get('code', 'NOTIFY_ERROR')
        self.body = body


class NotifyClient:
    def __init__(self, base_url, token, timeout=5, retries=2, retry_delay=0.3):
        self.base_url = base_url.rstrip('/')
        self.token = token
        self.timeout = timeout
        self.retries = retries
        self.retry_delay = retry_delay

    def call(self, method, path, json=None, idempotency_key=None, request_id=None):
        headers = {
            'Authorization': f'Bearer {self.token}',
            'X-Request-Id': request_id or str(uuid.uuid4()),
        }
        if idempotency_key:
            headers['Idempotency-Key'] = idempotency_key
        for attempt in range(self.retries + 1):
            try:
                r = requests.request(method, self.base_url + path, json=json, headers=headers, timeout=self.timeout)
            except requests.RequestException:
                r = None
            if r is not None and r.status_code != 503:
                body = r.json() if r.content else {}
                if r.status_code >= 400:
                    raise NotifyError(r.status_code, body)
                return r.status_code, body
            # повтор безопасен, запросы с изменением данных несут Idempotency-Key
            time.sleep(self.retry_delay * (attempt + 1))
        raise NotifyUnavailable()

    def send_code(self, attempt_id, user_id, phone, code, key, request_id=None):
        return self.call('POST', '/notify/v1/messages', {
            'attempt_id': attempt_id, 'user_id': user_id, 'template': 'login_code',
            'params': {'code': code}, 'recipient': {'phone': phone},
        }, idempotency_key=key, request_id=request_id)

    def bind_device(self, user_id, token, platform, name, session_id, key, request_id=None):
        return self.call('POST', '/notify/v1/devices', {
            'user_id': user_id, 'token': token, 'platform': platform, 'name': name, 'session_id': session_id,
        }, idempotency_key=key, request_id=request_id)

    def unbind_device(self, token, request_id=None):
        return self.call('DELETE', f'/notify/v1/devices/{token}', request_id=request_id)

    def security_alert(self, user_id, device_name, exclude_token, request_id=None):
        return self.call('POST', '/notify/v1/security-alerts', {
            'user_id': user_id, 'device_name': device_name, 'exclude_token': exclude_token,
        }, request_id=request_id)
