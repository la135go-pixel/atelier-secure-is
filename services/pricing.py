"""Расчёт стоимости заказа. Выполняется ТОЛЬКО на сервере."""
from decimal import ROUND_HALF_UP, Decimal

# Стоимость работы по видам изделий, руб. (учебные значения)
WORK_COST = {
    "пальто": 15000, "костюм": 14000, "платье": 9000, "брюки": 4500,
    "рубашка": 3500, "юбка": 3000, "жилет": 3800,
}


def calc_total(price_per_m, meters, garment) -> Decimal:
    """Цена ткани за метр * расход + стоимость работы."""
    total = Decimal(price_per_m) * Decimal(meters) + Decimal(WORK_COST[garment])
    return total.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
