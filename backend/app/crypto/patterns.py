"""Детекция типовых паттернов вывода средств и поведенческий анализ."""
from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from datetime import datetime

EXIT_TYPES = {"exchange_deposit", "otc", "exchange"}
OBFUSCATION_TYPES = {"mixer", "bridge"}
THRESHOLDS = [1000, 3000, 5000, 10000, 15000]


def _dt(s: str) -> datetime:
    return datetime.fromisoformat(s.replace(" ", "T"))


def short(a: str) -> str:
    return f"{a[:6]}…{a[-4:]}"


def detect(graph: dict, seed: str) -> dict:
    nodes, edges = graph["nodes"], graph["edges"]
    txs = sorted(graph["txs"], key=lambda t: t["ts"])
    out_tx: dict[str, list[dict]] = defaultdict(list)
    in_tx: dict[str, list[dict]] = defaultdict(list)
    for t in txs:
        out_tx[t["from"]].append(t)
        in_tx[t["to"]].append(t)
    sig: list[dict] = []

    def add(kind, title, severity, conf, addrs, details, category):
        sig.append({"type": kind, "title": title, "severity": severity, "confidence": conf, "addresses": addrs,
                    "details": details, "category": category})

    # --- источники средств у исходного адреса
    sources = [a for a, n in nodes.items() if n["hop"] == -1]
    src_public = [a for a in sources if nodes[a]["type"] in ("exchange",)]
    for a in src_public:
        e_amt = sum(t["amount"] for t in in_tx[seed] if t["from"] == a)
        add("public_source", f"Поступления на {short(seed)} с публичного сервиса «{nodes[a]['label']}» ({e_amt:,.0f} USDT)", "medium", 0.5,
            [a, seed], {"address": a, "amount": e_amt, "count": sum(1 for t in in_tx[seed] if t["from"] == a)}, "Связь с сервисом")
    # dust / подозрительно мелкие входы
    for t in in_tx[seed]:
        if t["amount"] < 1:
            add("tiny_inflow", f"Мелкое поступление {t['amount']} USDT на {short(seed)} с {short(t['from'])}", "medium", 0.4,
                [t["from"], seed], {"from": t["from"], "amount": t["amount"], "hash": t["hash"]}, "Связь")

    # --- сборщики (fan-in)
    for a, n in nodes.items():
        real_in = [t for t in in_tx[a] if t["amount"] >= 1]
        senders = {t["from"] for t in real_in}
        if len(senders) >= 4 or n.get("observed_senders", 0) >= 15:
            total = sum(t["amount"] for t in real_in)
            days = (_dt(real_in[-1]["ts"]) - _dt(real_in[0]["ts"])).days + 1 if real_in else 0
            cnt = len(senders) if len(senders) >= 4 else n.get("observed_senders", 0)
            add("collector", f"Кошелёк-сборщик {short(a)}: {cnt} отправителей, {total:,.0f} USDT в графе",
                "critical" if a == seed else "high", 0.8 if a == seed else 0.6, [a],
                {"address": a, "senders": len(senders), "observed_senders": n.get("observed_senders", 0), "amount": round(total, 2),
                 "days": days, "label": n["label"], "type": n["type"], "total_tx": n.get("total_tx")}, "Сбор средств")

    # --- дробление (fan-out) и структурирование
    for a, n in nodes.items():
        outs = [t for t in out_tx[a]]
        recv = {t["to"] for t in outs}
        if len(recv) >= 4 and len(outs) >= 5:
            add("splitting", f"Дробление: {short(a)} распределил {sum(t['amount'] for t in outs):,.0f} USDT на {len(recv)} адресов ({len(outs)} переводов)",
                "high", 0.8, [a] + sorted(recv), {"address": a, "receivers": sorted(recv), "count": len(outs),
                                                   "amount": round(sum(t['amount'] for t in outs), 2)}, "Дробление")
        for th in THRESHOLDS:
            below = [t for t in outs if 0.9 * th <= t["amount"] < th]
            if len(below) >= 4:
                add("structuring", f"Структурирование: {len(below)} переводов с {short(a)} на суммы чуть ниже {th:,} USDT", "high", 0.75,
                    [a], {"address": a, "threshold": th, "count": len(below), "amounts": sorted({t['amount'] for t in below})[:10]}, "Структурирование")
                break

    # --- транзитные (pass-through) кошельки
    transit = []
    for a, n in nodes.items():
        if a == seed or n["hop"] < 1 or n["type"] in EXIT_TYPES | OBFUSCATION_TYPES or not in_tx[a] or not out_tx[a]:
            continue
        first_in = in_tx[a][0]["ts"]
        out_after = sum(t["amount"] for t in out_tx[a] if t["ts"] >= first_in)
        ratio = out_after / n["in_sum"] if n["in_sum"] else 0
        holds = []
        for t in in_tx[a]:
            nxt = next((o for o in out_tx[a] if o["ts"] >= t["ts"]), None)
            if nxt:
                holds.append((_dt(nxt["ts"]) - _dt(t["ts"])).total_seconds() / 3600)
        if ratio >= 0.85 and holds and statistics.median(holds) <= 24:
            transit.append(a)
            add("transit", f"Транзитный кошелёк {short(a)}: пропустил {ratio * 100:.0f}% поступлений, медианное удержание {statistics.median(holds):.1f} ч",
                "high", 0.75, [a], {"address": a, "ratio": round(ratio, 2), "median_hold_h": round(statistics.median(holds), 1),
                                     "in_sum": n["in_sum"], "out_sum": n["out_sum"]}, "Транзит (дроп)")

    # --- нарушение хронологии (исходящий раньше первого входящего из графа)
    for a, n in nodes.items():
        if a == seed or n["hop"] < 1 or not in_tx[a]:
            continue
        first_in = in_tx[a][0]["ts"]
        early = [t for t in out_tx[a] if t["ts"] < first_in]
        for t in early:
            add("downstream_link", f"Перевод {t['amount']:,.0f} USDT с {short(a)} на {short(t['to'])}", "medium", 0.5, [a, t["to"]],
                {"from": a, "to": t["to"], "amount": t["amount"], "ts": t["ts"], "first_tainted_in": first_in, "hash": t["hash"]}, "Связь")

    # --- точки вывода и сокрытие
    for a, n in nodes.items():
        if n["type"] in EXIT_TYPES and in_tx[a]:
            add("exit_point", f"Точка вывода: {n['label'] or short(a)} — получено {n['in_sum']:,.0f} USDT", "critical", 0.85, [a],
                {"address": a, "label": n["label"], "type": n["type"], "amount": n["in_sum"], "count": n["in_count"],
                 "txs": [t["hash"] for t in in_tx[a]][:20], "first": in_tx[a][0]["ts"], "last": in_tx[a][-1]["ts"]}, "Точка вывода")
        if n["type"] in OBFUSCATION_TYPES and in_tx[a]:
            add("obfuscation", f"{'Миксер' if n['type'] == 'mixer' else 'Кросс-чейн мост'}: {n['label']} — {n['in_sum']:,.0f} USDT", "high", 0.8, [a],
                {"address": a, "label": n["label"], "type": n["type"], "amount": n["in_sum"], "count": n["in_count"]}, "Сокрытие происхождения")

    # --- поведенческий анализ: пачки операций и часы активности
    # Время раздачи с исходного адреса диктуется моментом платежа потерпевшего, поэтому режим работы
    # оператора оцениваем по «нижестоящим» кошелькам цепочки (hop ≥ 1), а пачки — по всем.
    downstream = {a for a, n in nodes.items() if n["hop"] >= 1 and n["type"] not in EXIT_TYPES | OBFUSCATION_TYPES and out_tx[a]}
    suspects = {seed} | downstream
    hours = Counter()
    bursts = []
    for a in sorted(suspects):  # фиксированный порядок: вывод детектора не зависит от процесса (важно для кэша ответов ИИ)
        o = out_tx[a]
        if a in downstream:
            for t in o:
                if not in_tx[a] or t["ts"] >= in_tx[a][0]["ts"]:
                    hours[_dt(t["ts"]).hour] += 1
        i = 0
        while i < len(o):
            j = i
            while j + 1 < len(o) and (_dt(o[j + 1]["ts"]) - _dt(o[i]["ts"])).total_seconds() <= 600:
                j += 1
            if j - i + 1 >= 4:
                bursts.append({"address": a, "count": j - i + 1, "start": o[i]["ts"], "end": o[j]["ts"],
                               "amount": round(sum(t["amount"] for t in o[i:j + 1]), 2)})
                i = j + 1
            else:
                i += 1
    if bursts:
        add("bursts", f"Пакетные операции: {len(bursts)} пачек по 4+ перевода за ≤10 минут (скрипт/один оператор)", "medium", 0.7,
            sorted({b["address"] for b in bursts}), {"bursts": bursts[:10]}, "Поведение")
    total = sum(hours.values())
    if total >= 8:
        hs = sorted(hours)
        top = sorted(hours.items(), key=lambda x: -x[1])
        cum, active = 0, []
        for h, c in top:
            active.append(h)
            cum += c
            if cum >= 0.9 * total:
                break
        lo, hi = min(active), max(active)
        guess = (9 - lo) if 0 <= 9 - lo <= 12 else None
        add("activity_window", f"Активность исходящих операций сосредоточена в {lo:02d}:00–{hi + 1:02d}:00 UTC", "info", 0.6,
            sorted(downstream), {"histogram": {str(h): hours[h] for h in range(24)}, "window_utc": [lo, hi + 1], "total": total,
                               "tz_guess": f"UTC+{guess}" if guess else None}, "Поведение")
    return {"signals": sig, "transit": transit}


def taint(graph: dict, seed: str) -> dict:
    """Пропорциональное (pro-rata / haircut) распространение «загрязнённых» средств по хронологии."""
    nodes = graph["nodes"]
    victims = {a for a, n in nodes.items() if n["hop"] == -1}
    bal_t: dict[str, float] = defaultdict(float)
    bal_c: dict[str, float] = defaultdict(float)
    received_t: dict[str, float] = defaultdict(float)
    flows: list[dict] = []
    for t in sorted(graph["txs"], key=lambda x: x["ts"]):
        a, b, amt = t["from"], t["to"], t["amount"]
        if a in victims and b == seed:
            tainted = amt if amt >= 1 else 0.0
        else:
            have = bal_t[a] + bal_c[a]
            frac = (bal_t[a] / have) if have > 0 else 0.0
            spend = min(amt, have) if have > 0 else 0.0
            tainted = spend * frac
            bal_t[a] -= tainted
            bal_c[a] -= spend - tainted
        clean = amt - tainted
        bal_t[b] += tainted
        bal_c[b] += clean
        received_t[b] += tainted
        if tainted > 0:
            flows.append({"from": a, "to": b, "tainted": round(tainted, 2), "ts": t["ts"], "hash": t["hash"]})
    stolen = received_t[seed]
    exits = {a: round(received_t[a], 2) for a, n in nodes.items()
             if n["type"] in EXIT_TYPES | OBFUSCATION_TYPES and received_t[a] > 0}
    remaining = {a: round(bal_t[a], 2) for a in nodes if bal_t[a] > 1 and nodes[a]["type"] not in EXIT_TYPES | OBFUSCATION_TYPES}
    return {"stolen_total": round(stolen, 2), "received": {a: round(v, 2) for a, v in received_t.items() if v > 0},
            "exits": exits, "remaining": remaining, "flows": flows}


def key_paths(graph: dict, seed: str, taint_res: dict, limit: int = 8) -> list[dict]:
    """Простые пути от исходного адреса к точкам вывода, ранжированные по объёму загрязнённых средств."""
    adj: dict[str, list[str]] = defaultdict(list)
    for e in graph["edges"]:
        adj[e["source"]].append(e["target"])
    rec = taint_res["received"]
    targets = set(taint_res["exits"])
    paths = []

    def dfs(node, path):
        if len(path) > 6:
            return
        if node in targets and node != seed:
            paths.append(list(path))
            return
        for nb in adj.get(node, []):
            if nb not in path and rec.get(nb, 0) > 0:
                dfs(nb, path + [nb])

    dfs(seed, [seed])
    ranked = sorted(({"path": p, "amount": min(rec.get(x, 0) for x in p[1:])} for p in paths), key=lambda x: -x["amount"])
    return ranked[:limit]
