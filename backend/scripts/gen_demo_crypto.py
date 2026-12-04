"""Генератор СИНТЕТИЧЕСКОГО кейса для Режима 2 (Crypto & Fraud Tracing).

Сценарий: фейковая инвест/P2P-площадка «USDT Profit 3%/день». 12 потерпевших переводят USDT (TRC-20)
на кошелёк-сборщик; средства дробятся на 5 дроп-кошельков, далее консолидация и вывод через
биржу, P2P-обменник, миксер и кросс-чейн мост.

Адреса сгенерированы случайно (формат TRON base58, 34 символа) — не являются реальными кошельками.
Метки сервисов («Биржа A», «Обменник CashFlow» и т.д.) вымышлены.

Специально добавлен шум для фазы самопроверки:
  * dust-транзакция от «похожего» адреса (address poisoning) на сборщик;
  * перевод дроп-кошелька, совершённый ДО получения средств потерпевших (нарушение причинности);
  * депозитный адрес биржи с десятками посторонних отправителей (не «сборщик» преступников);
  * неразмеченный высокочастотный сервис (тысячи контрагентов);
  * пополнения потерпевших напрямую с горячего кошелька биржи (вывод с биржи, а не соучастник).
"""
from __future__ import annotations

import hashlib
import json
import random
from datetime import datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "demo_data" / "crypto_p2p_scam.json"
rnd = random.Random(424242)
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def addr(prefix: str = "") -> str:
    body = prefix + "".join(rnd.choice(B58) for _ in range(33 - len(prefix)))
    return "T" + body


def txh() -> str:
    return hashlib.sha256(str(rnd.random()).encode()).hexdigest()


txs: list[dict] = []


def tx(frm, to, amount, ts: datetime):
    txs.append({"hash": txh(), "from": frm, "to": to, "amount": round(amount, 2), "ts": ts.strftime("%Y-%m-%d %H:%M:%S")})
    return txs[-1]


def main() -> None:
    T0 = datetime(2026, 11, 20, 6, 0)  # UTC
    C = addr("Scam")  # не «красивый», но узнаваемый для демо
    collector = C
    victims = [addr() for _ in range(12)]
    drops = [addr() for _ in range(5)]
    consol = addr()
    peel = addr()
    ex_hot = addr()            # Биржа A — горячий кошелёк (публичный)
    ex_dep = addr()            # Биржа A — депозитный адрес клиента (точка вывода)
    ex2_dep = addr()           # Биржа B — депозит
    otc = addr()               # P2P-обменник
    mixer = addr()             # миксер
    bridge = addr()            # мост
    poison = C[:5] + "".join(rnd.choice(B58) for _ in range(24)) + C[-5:]  # похожий адрес
    unrelated = addr()         # получатель «старого» перевода дропа
    psp = addr()               # неразмеченный высокочастотный сервис
    labels = {
        ex_hot: {"label": "Биржа A — горячий кошелёк", "type": "exchange", "total_tx": 1_840_221, "public": True},
        ex_dep: {"label": "Биржа A — депозитный адрес клиента", "type": "exchange_deposit", "total_tx": 412, "exchange": "Биржа A"},
        ex2_dep: {"label": "Биржа B — депозитный адрес клиента", "type": "exchange_deposit", "total_tx": 96, "exchange": "Биржа B"},
        otc: {"label": "P2P-обменник «CashFlow» (вымышл.)", "type": "otc", "total_tx": 23_118},
        mixer: {"label": "Сервис смешивания «Blender-T» (вымышл.)", "type": "mixer", "total_tx": 98_310},
        bridge: {"label": "Кросс-чейн мост TRON→ETH (вымышл.)", "type": "bridge", "total_tx": 501_004},
        psp: {"label": "", "type": "unknown", "total_tx": 7_412},
        collector: {"label": "", "type": "unknown"},
    }
    # --- потерпевшие → сборщик (5 дней). Трое пополняют прямо с горячего кошелька биржи (вывод на адрес сборщика)
    amounts = [1500, 2300, 9800, 4200, 3100, 6000, 2750, 5000, 1800, 7400, 3600, 2900]
    t = T0
    batches: list[tuple[datetime, float]] = []
    for i, (v, a) in enumerate(zip(victims, amounts)):
        t = T0 + timedelta(hours=10 * i + rnd.randint(0, 5), minutes=rnd.randint(0, 59))
        if i in (2, 6, 9):
            tx(ex_hot, collector, a, t)  # потерпевший вывел с биржи сразу на адрес мошенников
            labels.setdefault("_victim_via_exchange", []).append(v)
        else:
            tx(ex_hot, v, a + 5, t - timedelta(hours=2))  # потерпевший купил USDT на бирже
            tx(v, collector, a, t)
        batches.append((t, a))
    # dust-атака (address poisoning) на сборщик
    tx(poison, collector, 0.01, T0 + timedelta(days=2, hours=3))
    # --- сборщик дробит поступления на дропы: пачками, через 20–90 минут, суммы чуть ниже 5000
    pool = 0.0
    k = 0
    for i, (bt, a) in enumerate(batches):
        pool += a
        if i % 3 == 2:  # раз в три поступления — пакетная раздача
            start = bt + timedelta(minutes=rnd.randint(20, 90))
            n = 0
            while pool > 300:
                part = min(pool, rnd.choice([4950, 4980, 4990, 4970, 3900]))
                tx(collector, drops[k % 5], part, start + timedelta(minutes=n * rnd.randint(1, 2), seconds=rnd.randint(0, 50)))
                pool -= part
                k += 1
                n += 1
    # --- нарушение причинности: дроп 0 отправил 300 USDT ДО получения средств потерпевших
    first_d0 = min(datetime.fromisoformat(x["ts"]) for x in txs if x["to"] == drops[0])
    tx(drops[0], unrelated, 300, first_d0 - timedelta(hours=20))

    def outflow(d, targets, delay_h=(1, 5)):
        inc = sorted([x for x in txs if x["to"] == d], key=lambda x: x["ts"])
        for x in inc:
            t0 = datetime.fromisoformat(x["ts"]) + timedelta(hours=rnd.uniform(*delay_h))
            # оператор работает ~09:00–18:00 МСК (06–15 UTC)
            if t0.hour > 15:
                t0 = (t0 + timedelta(days=1)).replace(hour=6, minute=rnd.randint(0, 59))
            elif t0.hour < 6:
                t0 = t0.replace(hour=6, minute=rnd.randint(0, 59))
            remaining = x["amount"]
            for tgt, share in targets:
                amt = round(x["amount"] * share, 2) if share < 1 else remaining
                if amt <= 0:
                    continue
                tx(d, tgt, amt, t0)
                remaining -= amt
                t0 += timedelta(minutes=rnd.randint(2, 7))

    outflow(drops[0], [(consol, 0.98), (ex2_dep, 1)])
    outflow(drops[1], [(consol, 0.9), (psp, 1)])
    outflow(drops[2], [(mixer, 1)])
    outflow(drops[3], [(bridge, 1)])
    outflow(drops[4], [(otc, 0.85), (peel, 1)])
    # консолидация → депозит биржи A (тремя траншами)
    inc = sum(x["amount"] for x in txs if x["to"] == consol)
    last = max(datetime.fromisoformat(x["ts"]) for x in txs if x["to"] == consol)
    for i, share in enumerate([0.4, 0.35, 0.25]):
        tx(consol, ex_dep, round(inc * share, 2) - (1 if i == 2 else 0), last + timedelta(hours=3 + i * 2, minutes=rnd.randint(0, 50)))
    # peel → биржа B
    inc = sum(x["amount"] for x in txs if x["to"] == peel)
    tx(peel, ex2_dep, round(inc - 2, 2), max(datetime.fromisoformat(x["ts"]) for x in txs if x["to"] == peel) + timedelta(hours=2))
    # посторонние депозиты на адрес биржи A и сервис psp (фон)
    for _ in range(28):
        tx(addr(), ex_dep, rnd.randint(50, 3000), T0 + timedelta(hours=rnd.randint(0, 24 * 9)))
    for _ in range(35):
        tx(addr(), psp, rnd.randint(5, 500), T0 + timedelta(hours=rnd.randint(0, 24 * 9)))
    vve = labels.pop("_victim_via_exchange", [])
    txs.sort(key=lambda x: x["ts"])
    meta = {
        "title": "P2P-скам «USDT Profit 3%/день»: трассировка вывода средств",
        "description": "Синтетический кейс. Потерпевшие (12 заявлений) переводили USDT TRC-20 на кошелёк, указанный «менеджером» "
                       "площадки. Требуется установить цепочку вывода средств и точки обналичивания.",
        "seed": collector,
        "victims": victims,
        "victims_via_exchange": vve,
        "victim_tx_example": next(x["hash"] for x in txs if x["to"] == collector and x["from"] in victims),
        "chain": "tron",
        "synthetic": True,
        "roles_ground_truth": {"collector": collector, "drops": drops, "consolidation": consol, "peel": peel, "poison": poison},
        **{"tagline": "12 потерпевших → сборщик → 5 дропов → биржи, обменник, миксер, мост", "difficulty": "базовый", "tags": ["TRON", "USDT TRC-20", "P2P-скам", "дропы"], "noise": ["address poisoning", "старая операция дропа", "депозит биржи с посторонними", "высокочастотный сервис", "выводы потерпевших с биржи"]},
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps({"meta": meta, "labels": labels, "txs": txs}, ensure_ascii=False, indent=1), encoding="utf-8")
    print("seed", collector, "txs", len(txs), "->", OUT)


if __name__ == "__main__":
    main()
