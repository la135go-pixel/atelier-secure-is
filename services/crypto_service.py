"""Прикладное шифрование: мерки и телефоны (Fernet), слепой индекс телефона (HMAC).

Ключи читаются из .env:
    FERNET_KEYS="новый_ключ,старый_ключ"  - шифрует первый, расшифровывает любой
    HMAC_KEY_PHONE=<64 hex-символа>       - ключ слепого индекса телефона
"""
import hashlib
import hmac
import json
import os

from cryptography.fernet import Fernet, MultiFernet
from dotenv import load_dotenv

load_dotenv()

_fernet = MultiFernet([Fernet(k.strip()) for k in os.environ["FERNET_KEYS"].split(",")])
_PHONE_KEY = bytes.fromhex(os.environ["HMAC_KEY_PHONE"])


def encrypt_json(data: dict) -> str:
    """Мерки -> JSON -> токен Fernet (строка для поля data_enc)."""
    raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
    return _fernet.encrypt(raw).decode("ascii")


def decrypt_json(token: str) -> dict:
    """Токен -> мерки. При подмене токена бросает cryptography.fernet.InvalidToken."""
    return json.loads(_fernet.decrypt(token.encode("ascii")))


def encrypt_text(text: str) -> str:
    """Шифрует строку (например, телефон)."""
    return _fernet.encrypt(text.encode("utf-8")).decode("ascii")


def decrypt_text(token: str) -> str:
    return _fernet.decrypt(token.encode("ascii")).decode("utf-8")


def rotate(token: str) -> str:
    """Перешифровывает токен первым (новым) ключом списка FERNET_KEYS."""
    return _fernet.rotate(token.encode("ascii")).decode("ascii")


def normalize_phone(phone: str) -> str:
    """Оставляет цифры и берёт последние десять (без +7 / 8)."""
    digits = "".join(ch for ch in phone if ch.isdigit())
    return digits[-10:]


def phone_hmac(phone: str) -> str:
    """Слепой индекс: по нему ищем клиента, не храня номер открытым текстом."""
    msg = normalize_phone(phone).encode()
    return hmac.new(_PHONE_KEY, msg, hashlib.sha256).hexdigest()
