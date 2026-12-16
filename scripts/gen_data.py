"""Генерация тестовых данных: 150 тканей, 20 пользователей, 1200 клиентов, 5200 заказов.

Запуск (из корня проекта, после schema.sql и roles.sql):
    python scripts/gen_data.py
Мерки и телефоны шифруются тем же crypto_service, что и рабочие данные.
"""
import random
import sys
import time
from datetime import timedelta
from decimal import Decimal
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from faker import Faker
from sqlalchemy import func, select

from app import create_app
from extensions import db
from models import Client, Fabric, Measurement, Order, Payment, User, utcnow
from services import audit_service, auth_service, crypto_service, pricing

N_FABRICS, N_CLIENTS, N_ORDERS, BATCH = 150, 1200, 5200, 500
DEMO_PASSWORD = "Demo-Passw0rd-2026!"          # >= 15 символов; только для тестовых учётных записей

STATUSES = ["принят", "в работе", "примерка", "готов", "выдан", "отменён"]
WEIGHTS = [8, 12, 8, 10, 58, 4]                # ~58 % заказов выданы
TYPES = ["Шерсть", "Лён", "Хлопок", "Шёлк", "Вискоза", "Кашемир", "Габардин", "Креп", "Твид", "Бархат"]
COLORS = ["чёрный", "белый", "серый", "синий", "бежевый", "зелёный", "бордовый", "коричневый"]
COMPOSITIONS = ["100% шерсть", "100% лён", "100% хлопок", "шёлк 100%", "вискоза 70%, полиэстер 30%",
                "шерсть 80%, кашемир 20%", "хлопок 60%, полиэстер 40%"]

fake = Faker("ru_RU")
Faker.seed(2026)
random.seed(2026)


def make_measurements() -> dict:
    return {"рост": random.randint(150, 195), "грудь": random.randint(80, 125),
            "талия": random.randint(60, 110), "бёдра": random.randint(85, 125),
            "рукав": random.randint(55, 68), "плечи": random.randint(36, 52)}


def main():
    app = create_app()
    started = time.perf_counter()
    with app.app_context(), app.test_request_context():
        if db.session.scalar(select(func.count(User.id))):
            print("В базе уже есть данные. Очистите таблицы или создайте БД заново.")
            return

        # 1. Пользователи: администратор, 4 портных, 15 клиентов (каждый хеш со своей солью)
        users = [User(email="admin@atelier.test", role="admin",
                      password_hash=auth_service.hash_password(DEMO_PASSWORD))]
        users += [User(email=f"tailor{i}@atelier.test", role="tailor",
                       password_hash=auth_service.hash_password(DEMO_PASSWORD)) for i in range(1, 5)]
        users += [User(email=f"client{i}@atelier.test", role="client",
                       password_hash=auth_service.hash_password(DEMO_PASSWORD)) for i in range(1, 16)]
        db.session.add_all(users)
        db.session.flush()
        admin = users[0]
        tailors = [u for u in users if u.role == "tailor"]
        client_users = [u for u in users if u.role == "client"]

        # 2. Ткани
        fabrics = []
        for i in range(1, N_FABRICS + 1):
            t, c = random.choice(TYPES), random.choice(COLORS)
            fabrics.append(Fabric(
                article=f"TK-{i:04d}", name=f"{t} {fake.word()}", composition=random.choice(COMPOSITIONS),
                color=c, price_per_m=Decimal(random.randint(450, 4500)),
                stock_m=Decimal(random.randint(20, 300))))
        db.session.add_all(fabrics)
        db.session.flush()

        # 3. Клиенты и мерки (телефон и мерки - только шифротекст)
        clients, measurements = [], {}
        for i in range(N_CLIENTS):
            phone = "9" + fake.numerify("#########")
            clients.append(Client(
                user_id=client_users[i].id if i < len(client_users) else None,
                full_name=fake.name(),
                phone_enc=crypto_service.encrypt_text(phone),
                phone_hmac=crypto_service.phone_hmac(phone)))
        db.session.add_all(clients)
        db.session.flush()
        for c in clients:
            m = Measurement(client_id=c.id, taken_by=random.choice(tailors).id,
                            data_enc=crypto_service.encrypt_json(make_measurements()))
            db.session.add(m)
            measurements[c.id] = m
        db.session.flush()
        db.session.commit()

        # 4. Заказы и платежи пакетами по BATCH
        now = utcnow()
        for start in range(0, N_ORDERS, BATCH):
            for _ in range(min(BATCH, N_ORDERS - start)):
                client = random.choice(clients)
                fabric = random.choice(fabrics)
                garment = random.choice(list(pricing.WORK_COST))
                meters = Decimal(random.randint(150, 450)) / 100
                status = random.choices(STATUSES, WEIGHTS)[0]
                # Завершённые заказы создаём не менее 50 дней назад, чтобы срок,
                # оплата и updated_at не оказались в будущем.
                if status == "выдан":
                    created = now - timedelta(days=random.randint(60, 730),
                                              hours=random.randint(1, 23),
                                              minutes=random.randint(0, 59))
                elif status == "отменён":
                    created = now - timedelta(days=random.randint(50, 730),
                                              hours=random.randint(1, 23),
                                              minutes=random.randint(0, 59))
                else:
                    created = now - timedelta(days=random.randint(0, 730),
                                              hours=random.randint(1, 23),
                                              minutes=random.randint(0, 59))
                due_date = (created + timedelta(days=random.randint(7, 45))).date()
                final_paid_at = (created + timedelta(days=random.randint(7, 40))
                                 if status == "выдан" else None)
                if status == "выдан":
                    updated_at = final_paid_at
                elif status == "отменён":
                    updated_at = created + timedelta(days=random.randint(0, 10),
                                                     hours=random.randint(1, 23))
                else:
                    updated_at = min(created + timedelta(days=random.randint(0, 20),
                                                         hours=random.randint(1, 23)), now)
                tailor = None if status == "принят" and random.random() < 0.5 else random.choice(tailors)
                order = Order(
                    client_id=client.id, tailor_id=tailor.id if tailor else None, fabric_id=fabric.id,
                    measurement_id=measurements[client.id].id, garment=garment,
                    comment=fake.sentence(nb_words=6), meters=meters,
                    total_price=pricing.calc_total(fabric.price_per_m, meters, garment),
                    status=status, due_date=due_date,
                    created_at=created, updated_at=updated_at)
                db.session.add(order)
                db.session.flush()
                accepter = (tailor or random.choice(tailors)).id
                method = random.choice(["cash", "card"])
                if status == "выдан":
                    pre = (order.total_price * Decimal("0.3")).quantize(Decimal("0.01"))
                    db.session.add(Payment(order_id=order.id, amount=pre, kind="prepayment", method=method,
                                           accepted_by=accepter, paid_at=created + timedelta(hours=1)))
                    db.session.add(Payment(order_id=order.id, amount=order.total_price - pre, kind="final",
                                           method=method, accepted_by=accepter, paid_at=final_paid_at))
                elif status in ("в работе", "примерка", "готов") or (status == "принят" and random.random() < 0.5):
                    pre = (order.total_price * Decimal("0.3")).quantize(Decimal("0.01"))
                    db.session.add(Payment(order_id=order.id, amount=pre, kind="prepayment", method=method,
                                           accepted_by=accepter, paid_at=created + timedelta(hours=1)))
            db.session.commit()
            print(f"  заказов создано: {min(start + BATCH, N_ORDERS)} / {N_ORDERS}")

        # 5. Демонстрационные события журнала (цепочка HMAC строится как в рабочем режиме)
        actions = ["login", "update", "status_change", "view_measurements", "access_denied", "payment"]
        audit_service.log("seed", "orders", fields=[f"bulk_insert: {N_ORDERS}"], user_id=admin.id, role="admin")
        for i in range(300):
            actor = random.choice(users)
            audit_service.log(random.choice(actions), "order", random.randint(1, N_ORDERS),
                              user_id=actor.id, role=actor.role)
            if i % 50 == 49:
                db.session.commit()
        db.session.commit()

        total = db.session.scalar(select(func.count(Order.id)))
        print(f"\nГотово за {time.perf_counter() - started:.1f} с. Заказов в базе: {total}.")
        print(f"Учётные записи: admin@atelier.test, tailor1..4@atelier.test, client1..15@atelier.test; "
              f"пароль: {DEMO_PASSWORD}")


if __name__ == "__main__":
    main()
