"""Генерация ключей для .env. Запуск: python scripts/make_keys.py"""
import secrets

from cryptography.fernet import Fernet

print("SECRET_KEY=" + secrets.token_urlsafe(48))
print("FERNET_KEYS=" + Fernet.generate_key().decode())
print("HMAC_KEY_PHONE=" + secrets.token_hex(32))
print("HMAC_KEY_AUDIT=" + secrets.token_hex(32))
print("\nВставьте строки в файл .env. Не коммитьте .env и не теряйте FERNET_KEYS: "
      "без ключа мерки и телефоны расшифровать невозможно.")
