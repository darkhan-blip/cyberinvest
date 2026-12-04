"""Самопроверка Режима 2: отсеять публичные сервисы, dust-атаки и связи без причинности."""
from __future__ import annotations

from .patterns import short

PUBLIC_TX_THRESHOLD = 5000


def review(findings: list[dict], graph: dict, taint_res: dict, seed: str) -> list[dict]:
    nodes = graph["nodes"]
    verdicts = []
    rec = taint_res["received"]
    for f in findings:
        d, t, fid = f["details"], f["type"], f["id"]
        if t == "collector":
            a = d["address"]
            n = nodes.get(a, {})
            if n.get("type") in ("exchange", "exchange_deposit", "otc"):
                verdicts.append(dict(finding_id=fid, verdict="reject",
                                     reason=f"{short(a)} размечен как «{n.get('label')}»: множество посторонних отправителей — норма для сервиса. "
                                            "Это точка вывода (KYC-запрос), а не кошелёк-сборщик преступной группы"))
                continue
            if a != seed and (n.get("total_tx") or 0) >= PUBLIC_TX_THRESHOLD:
                verdicts.append(dict(finding_id=fid, verdict="reject",
                                     reason=f"{short(a)}: {n.get('total_tx'):,} операций и {d['observed_senders']} независимых отправителей — "
                                            f"профиль публичного сервиса/платёжного шлюза; в граф попало лишь {rec.get(a, 0):,.0f} USDT. Требуется атрибуция, но не «сборщик»"))
                continue
            if a == seed:
                verdicts.append(dict(finding_id=fid, verdict="keep", reason="Поступления от заявленных потерпевших и немедленное перераспределение подтверждают роль сборщика"))
                continue
        if t == "public_source":
            verdicts.append(dict(finding_id=fid, verdict="downgrade", new_severity="info", new_confidence=0.3,
                                 reason="Горячий кошелёк биржи — публичный сервис: переводы являются выводом средств потерпевшими со своих биржевых счетов. "
                                        "Не соучастник; запросить у биржи данные инициаторов вывода"))
            continue
        if t == "tiny_inflow":
            frm = d["from"]
            lookalike = frm[:4] == seed[:4] and frm[-4:] == seed[-4:] and frm != seed
            verdicts.append(dict(finding_id=fid, verdict="reject",
                                 reason=(f"Dust-перевод {d['amount']} USDT с адреса, совпадающего с {short(seed)} по первым и последним символам — "
                                         "атака подмены адреса (address poisoning). К движению похищенных средств не относится")
                                 if lookalike else f"Мизерная сумма {d['amount']} USDT — спам/dust, причинной связи нет"))
            continue
        if t == "downstream_link":
            verdicts.append(dict(finding_id=fid, verdict="reject",
                                 reason=f"Перевод совершён {d['ts']}, раньше первого поступления средств потерпевших на {short(d['from'])} ({d['first_tainted_in']}) — "
                                        "причинно-следственной связи нет, адрес исключён из цепочки"))
            continue
        if t == "exit_point":
            got = rec.get(d["address"], 0)
            if got < 1:
                verdicts.append(dict(finding_id=fid, verdict="reject", reason="По пропорциональному анализу средства потерпевших на этот адрес не поступали"))
            else:
                verdicts.append(dict(finding_id=fid, verdict="keep",
                                     reason=f"По pro-rata анализу сюда поступило ≈{got:,.0f} USDT средств потерпевших — основание для запроса"))
            continue
        if t == "obfuscation":
            verdicts.append(dict(finding_id=fid, verdict="keep", reason="Сервис размечен; дальнейшая трассировка через него вероятностная — требуется отдельный анализ/запрос"))
            continue
        if t == "transit" and rec.get(d["address"], 0) < 1:
            verdicts.append(dict(finding_id=fid, verdict="downgrade", new_severity="low", new_confidence=0.3,
                                 reason="Транзит подтверждён, но средства потерпевших через адрес не проходили"))
            continue
        verdicts.append(dict(finding_id=fid, verdict="keep", reason="Опровергающих признаков (публичный сервис, dust, хронология) не найдено"))
    return verdicts
