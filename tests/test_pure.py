"""Проверки без БД: python -m unittest discover -s tests
Если переменные окружения тестовых ключей не заданы, подставляются тестовые значения.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from cryptography.fernet import Fernet, InvalidToken

os.environ.setdefault("FERNET_KEYS", Fernet.generate_key().decode())
os.environ.setdefault("HMAC_KEY_PHONE", "11" * 32)
os.environ.setdefault("HMAC_KEY_AUDIT", "22" * 32)

from services import audit_chain, crypto_service, pricing


class CryptoTests(unittest.TestCase):
    def test_roundtrip(self):
        data = {"рост": 170, "грудь": 92.5}
        token = crypto_service.encrypt_json(data)
        self.assertNotIn("170", token)
        self.assertEqual(crypto_service.decrypt_json(token), data)

    def test_same_plaintext_different_tokens(self):
        a = crypto_service.encrypt_text("9001234567")
        b = crypto_service.encrypt_text("9001234567")
        self.assertNotEqual(a, b)

    def test_tamper_detected(self):
        token = crypto_service.encrypt_json({"рост": 170})
        broken = token[:30] + ("A" if token[30] != "A" else "B") + token[31:]
        with self.assertRaises(InvalidToken):
            crypto_service.decrypt_json(broken)

    def test_phone_hmac_normalizes(self):
        self.assertEqual(crypto_service.phone_hmac("+7 (900) 123-45-67"),
                         crypto_service.phone_hmac("8 900 123 45 67"))


class ChainTests(unittest.TestCase):
    def test_chain_detects_change(self):
        ts = datetime.now(timezone.utc)
        h1 = audit_chain.compute(audit_chain.GENESIS, ts, 1, "client", "login", "user", 1, None)
        h2 = audit_chain.compute(h1, ts + timedelta(seconds=1), 1, "client", "update", "order", 5, ["status"])
        forged = audit_chain.compute(audit_chain.GENESIS, ts, 1, "client", "logout", "user", 1, None)
        self.assertNotEqual(h1, forged)
        self.assertNotEqual(h2, audit_chain.compute(
            forged, ts + timedelta(seconds=1), 1, "client", "update", "order", 5, ["status"]))

    def test_role_is_authenticated(self):
        ts = datetime.now(timezone.utc)
        h_client = audit_chain.compute(audit_chain.GENESIS, ts, 1, "client", "login", "user", 1, None)
        h_admin = audit_chain.compute(audit_chain.GENESIS, ts, 1, "admin", "login", "user", 1, None)
        self.assertNotEqual(h_client, h_admin)

    def test_timezone_independent(self):
        ts = datetime(2026, 11, 1, 12, 0, 0, 123456, tzinfo=timezone.utc)
        msk = ts.astimezone(timezone(timedelta(hours=3)))
        self.assertEqual(audit_chain.compute("0" * 64, ts, 1, "client", "a", "e", 1, None),
                         audit_chain.compute("0" * 64, msk, 1, "client", "a", "e", 1, None))
        naive = ts.replace(tzinfo=None)  # как отдаёт SQLite
        self.assertEqual(audit_chain.compute("0" * 64, ts, 1, "client", "a", "e", 1, None),
                         audit_chain.compute("0" * 64, naive, 1, "client", "a", "e", 1, None))


class PricingTests(unittest.TestCase):
    def test_total(self):
        self.assertEqual(pricing.calc_total(Decimal("1000"), Decimal("2.5"), "брюки"), Decimal("7000.00"))


if __name__ == "__main__":
    unittest.main()
