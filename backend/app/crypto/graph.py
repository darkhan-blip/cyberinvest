"""Построение графа движения средств на N хопов с ограничениями (защита от взрыва графа и циклов)."""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime

from .providers import ChainedProvider, Tx

STOP_TYPES = {"exchange", "exchange_deposit", "otc", "mixer", "bridge"}


def trace(provider: ChainedProvider, seed: str, hops: int, min_amount: float, start: datetime | None,
          end: datetime | None, max_nodes: int, max_tx: int) -> dict:
    nodes: dict[str, dict] = {}
    txs: dict[str, Tx] = {}
    observed: dict[str, set] = defaultdict(set)  # наблюдаемые отправители (для оценки «публичности»)
    truncated = False
    api_calls = 0

    def add_node(a: str, hop: int):
        if a not in nodes:
            lbl = provider.label(a)
            nodes[a] = {"id": a, "hop": hop, "label": lbl.get("label", ""), "type": lbl.get("type") or "unknown",
                        "total_tx": lbl.get("total_tx"), "expanded": False, "source": None}
        return nodes[a]

    def in_window(t: Tx) -> bool:
        return (start is None or t.ts >= start) and (end is None or t.ts <= end)

    n0 = add_node(seed, 0)
    n0["is_seed"] = True
    frontier = [seed]
    for hop in range(hops + 1):
        nxt: list[str] = []
        for a in frontier:
            n = nodes[a]
            stop = n["type"] in STOP_TYPES and a != seed
            try:
                transfers = provider.transfers(a, max_tx)
                api_calls += 1
            except Exception as e:  # noqa: BLE001
                n["error"] = str(e)
                continue
            n["source"] = provider.sources.get(a)
            for t in transfers:
                if t.to == a:
                    observed[a].add(t.frm)
            if stop or hop == hops:
                continue  # точку выхода/миксер не раскрываем; последний хоп — только «осмотр»
            n["expanded"] = True
            for t in transfers:
                if not in_window(t) or t.amount < min_amount:
                    continue
                if t.frm == a and t.to != a:
                    if t.to not in nodes:
                        if len(nodes) >= max_nodes:
                            truncated = True
                            continue
                        add_node(t.to, hop + 1)
                        nxt.append(t.to)
                    txs[t.hash + t.to] = t
                elif t.to == a and a == seed and t.frm != a:
                    if t.frm not in nodes:
                        if len(nodes) >= max_nodes:
                            truncated = True
                            continue
                        add_node(t.frm, -1)
                    txs[t.hash + t.frm] = t
        frontier = nxt
        if not frontier:
            break

    # агрегированные рёбра
    edges: dict[tuple[str, str], dict] = {}
    for t in sorted(txs.values(), key=lambda x: x.ts):
        if t.frm not in nodes or t.to not in nodes:
            continue
        e = edges.setdefault((t.frm, t.to), {"source": t.frm, "target": t.to, "amount": 0.0, "count": 0, "txs": [],
                                              "first": t.ts.strftime("%Y-%m-%d %H:%M:%S")})
        e["amount"] += t.amount
        e["count"] += 1
        e["last"] = t.ts.strftime("%Y-%m-%d %H:%M:%S")
        e["txs"].append(t.to_dict())
    for a, n in nodes.items():
        ins = [e for e in edges.values() if e["target"] == a]
        outs = [e for e in edges.values() if e["source"] == a]
        n["in_sum"] = round(sum(e["amount"] for e in ins), 2)
        n["out_sum"] = round(sum(e["amount"] for e in outs), 2)
        n["in_count"] = sum(e["count"] for e in ins)
        n["out_count"] = sum(e["count"] for e in outs)
        n["senders"] = len(ins)
        n["receivers"] = len(outs)
        n["observed_senders"] = len(observed.get(a, ()))
        ts = [t["ts"] for e in ins + outs for t in e["txs"]]
        n["first_ts"], n["last_ts"] = (min(ts), max(ts)) if ts else (None, None)
    for e in edges.values():
        e["amount"] = round(e["amount"], 2)
    return {"nodes": nodes, "edges": list(edges.values()), "txs": [t.to_dict() for t in sorted(txs.values(), key=lambda x: x.ts)],
            "truncated": truncated, "api_calls": api_calls, "errors": provider.errors[-5:]}
