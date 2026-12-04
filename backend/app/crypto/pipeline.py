"""Режим 2 — Crypto & Fraud Tracing: фазы Mulder поверх общего движка.

С ИИ: детекторы паттернов выдают зацепки (L-xx), а ИИ-аналитик сам изучает граф, профили адресов и историю
через блокчейн-API, сдаёт находки со ссылками на TC-xxx и отклоняет ложные связи. Без ИИ — правила.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from ..agent import agentic, llm
from ..agent.agentic import AgentTool
from ..agent.engine import Investigation
from ..config import settings
from ..reports.render import crypto_markdown, draft_requests
from . import critique, patterns
from .graph import trace
from .patterns import short
from .providers import ChainedProvider, EtherscanProvider, OfflineProvider, TronscanProvider, detect_chain

UTC = timezone.utc
HYPOTHESES = [
    ("H1", "Является ли исходный адрес кошельком-сборщиком средств потерпевших?", {"collector"}),
    ("H2", "Применялось ли дробление/структурирование сумм и транзит через дроп-кошельки?", {"splitting", "structuring", "transit"}),
    ("H3", "Использовались ли миксеры или кросс-чейн мосты для сокрытия происхождения средств?", {"obfuscation"}),
    ("H4", "Где точки вывода (биржи, обменники), куда можно направить запрос и требование о заморозке?", {"exit_point"}),
    ("H5", "Есть ли поведенческие признаки единого оператора (пакетные операции, режим работы)?", {"bursts", "activity_window"}),
]
H_NOISE = ("H6", "Не являются ли часть «связанных» узлов публичными сервисами или ложными связями (биржи, dust-атаки, нарушение хронологии)?",
           {"public_source", "tiny_inflow", "downstream_link"})
SEV_RISK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
# направления параллельной экстракции
OUTFLOW_TYPES = {"splitting", "structuring", "transit", "exit_point", "obfuscation"}
EXTRACTION_TRACKS = [
    ("вывод средств: транзит, дробление, биржи", OUTFLOW_TYPES),
    ("сбор средств: потерпевшие, сборщик, поведение", None),  # всё остальное
]


def _parse_date(s: str | None, end: bool = False) -> datetime | None:
    if not s:
        return None
    dt = datetime.fromisoformat(s)
    if len(s) <= 10 and end:
        dt = dt.replace(hour=23, minute=59, second=59)
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


ANALYST_SYSTEM = (
    "Ты — ИИ-аналитик по отслеживанию криптовалют (blockchain forensics, AML) подразделения по борьбе с "
    "киберпреступностью. Расследуешь движение USDT от потерпевших мошенничества. У тебя есть граф переводов, "
    "профили адресов, история адреса через API (Tronscan/Etherscan, кэш, оффлайн-набор), метки сервисов и "
    "зацепки автоматических детекторов (L-xx: сборщик, дробление, транзит, точки вывода, миксеры). Зацепки — "
    "подсказки, а не факты: проверь их по переводам и профилям адресов, затем сдай находку (submit_finding) или "
    "отклони (dismiss_lead). Будь скептичен: биржевые депозиты с сотнями посторонних отправителей — не сборщики; "
    "микропереводы с похожего адреса — address poisoning; перевод ДО получения средств потерпевших не может быть "
    "их движением. Цель — найти точки вывода (биржи, обменники) для запросов KYC и заморозки."
)


def _lead_short(l: dict) -> dict:
    return {"id": l["id"], "type": l["type"], "title": l["title"][:120], "severity": l["severity"]}


class CryptoPipeline:
    mode = "crypto"

    def __init__(self, params: dict, demo_path: Path | None = None, demo_data: dict | None = None):
        self.p = params
        self.demo_path = demo_path
        self.demo_data = demo_data  # перемешанный вариант демо-набора (свежие адреса и хэши)

    # ======================================================= 1. CATALOG
    def catalog(self, inv: Investigation) -> None:
        target = self.p["target"].strip()
        info = inv.tool("classify_input", lambda value: {"value": value, "kind": detect_chain(value)},
                        summarize=lambda r: f"тип входа: {r['kind']}", value=target)
        kind = info["kind"]
        if kind == "unknown":
            raise ValueError("Не удалось распознать адрес/хэш: ожидается адрес TRON (T…), EVM (0x…) или хэш транзакции")
        offline = (OfflineProvider(self.demo_data) if self.demo_data
                   else OfflineProvider(self.demo_path) if self.demo_path and self.demo_path.exists() else None)
        live = None
        if self.p.get("live", True) and not self.p.get("demo"):
            live = EtherscanProvider() if kind in ("evm", "evm_tx") else TronscanProvider()
        prov = ChainedProvider(live, offline)
        inv.ctx["prov"] = prov
        inv.step(f"Источник данных: {prov.name}" + (" (демо-кейс, синтетические данные)" if self.p.get("demo") else " с кэшированием в SQLite и оффлайн-фолбэком"))
        seed = target
        if kind.endswith("_tx"):
            txs = inv.tool("resolve_transaction", prov.tx, summarize=lambda r: f"переводов в транзакции: {len(r or [])}", h=target)
            if not txs:
                raise ValueError("Транзакция не найдена ни в API, ни в кэше")
            main = max(txs, key=lambda t: t.amount)
            seed = main.to
            inv.step(f"Транзакция потерпевшего: {main.amount:,.2f} {main.token} {short(main.frm)} → {short(main.to)} ({main.ts:%Y-%m-%d %H:%M} UTC). "
                     f"Получатель принят за исходный адрес трассировки.")
            inv.result["victim_tx"] = main.to_dict()
        inv.ctx["seed"] = seed
        hops = max(1, min(int(self.p.get("hops", 3)), settings.max_hops))
        inv.ctx["hops"] = hops
        inv.step(f"План: граф на {hops} хоп(а) вперёд + 1 хоп назад (источники), фильтр ≥{self.p.get('min_amount', 0)} USDT, "
                 f"окно {self.p.get('start') or '—'} … {self.p.get('end') or '—'}; лимит {settings.max_nodes} узлов")
        for hid, q, _ in HYPOTHESES:
            inv.add_hypothesis(hid, q)
            inv.pause(0.2)
        inv.add_hypothesis(H_NOISE[0], H_NOISE[1])
        llm.llm_plan(inv, {"mode": "crypto_tracing", "seed": seed, "chain": kind, "hops": hops,
                           "case_description": (offline.meta.get("description") if offline else "") or self.p.get("description", ""),
                           "existing_hypotheses": [q for _, q, _ in HYPOTHESES] + [H_NOISE[1]]})

    # ==================================================== 2. EXTRACTION
    def extraction(self, inv: Investigation) -> None:
        seed = inv.ctx["seed"]
        g = inv.tool("trace_funds_graph", trace,
                     summarize=lambda g: f"узлов {len(g['nodes'])}, рёбер {len(g['edges'])}, переводов {len(g['txs'])}, запросов к источнику {g['api_calls']}"
                                         + (" (граф усечён по лимиту)" if g["truncated"] else ""),
                     provider=inv.ctx["prov"], seed=seed, hops=inv.ctx["hops"], min_amount=float(self.p.get("min_amount") or 0),
                     start=_parse_date(self.p.get("start")), end=_parse_date(self.p.get("end"), end=True),
                     max_nodes=settings.max_nodes, max_tx=settings.max_tx_per_address)
        if not g:
            return
        inv.ctx["graph"], inv.ctx["trace_tc"] = g, inv.last_tool_call
        for err in g["errors"]:
            inv.step(f"Внешний API: {err} — использован кэш/оффлайн-набор", level="warning")
        labeled = [n for n in g["nodes"].values() if n["label"]]
        inv.step(f"Размеченные сервисы в графе: {len(labeled)} — " + "; ".join(n['label'] for n in labeled[:6]))
        pat = inv.tool("extract_patterns", patterns.detect, summarize=lambda r: f"зацепок {len(r['signals'])}", graph=g, seed=seed)
        pat_tc = inv.last_tool_call
        tr = inv.tool("taint_analysis", patterns.taint,
                      summarize=lambda r: f"средства потерпевших {r['stolen_total']:,.0f} USDT, до точек вывода/сокрытия {sum(r['exits'].values()):,.0f} USDT",
                      graph=g, seed=seed)
        taint_tc = inv.last_tool_call
        paths = inv.tool("key_paths", patterns.key_paths, summarize=lambda r: f"цепочек к точкам вывода: {len(r)}",
                         graph=g, seed=seed, taint_res=tr)
        inv.ctx.update(taint=tr, paths=paths or [], pat=pat, taint_tc=taint_tc, paths_tc=inv.last_tool_call, sig_by_fid={}, addressed=set())
        leads = {}
        for i, s in enumerate((pat or {}).get("signals", []), 1):
            lid = f"L-{i:02d}"
            tcs = [pat_tc, inv.ctx["trace_tc"]] + ([taint_tc] if s["type"] in ("exit_point", "obfuscation", "transit") else [])
            leads[lid] = {**s, "id": lid, "tc": tcs}
        inv.ctx["leads"] = leads
        if tr:
            inv.step(f"Pro-rata анализ: из {tr['stolen_total']:,.0f} USDT потерпевших до точек вывода/сокрытия дошло "
                     f"{sum(tr['exits'].values()):,.0f} USDT; остаток на кошельках цепочки {sum(tr['remaining'].values()):,.0f} USDT")
        if agentic.available(inv):
            # Параллельная экстракция: «вход» (кто и как собирал деньги потерпевших) и «выход» (куда и как выводили)
            specs = []
            for label, types in EXTRACTION_TRACKS:
                mine = [l for l in leads.values() if (l["type"] in types if types else l["type"] not in OUTFLOW_TYPES)]
                if mine:
                    specs.append(agentic.AgentSpec(f"ИИ-аналитик · {label}", ANALYST_SYSTEM, self._extraction_task(inv, label, mine, taint_tc),
                                                   self._tools(inv, "extraction"), max_steps=6))
            if not specs:
                specs.append(agentic.AgentSpec("ИИ-аналитик", ANALYST_SYSTEM, self._extraction_task(inv, "весь граф", [], taint_tc),
                                               self._tools(inv, "extraction"), max_steps=5))
            results = agentic.run_agents(inv, specs)
            inv.ctx["agent_ok"] = any(r.ok for r in results)
            if not inv.ctx["agent_ok"] and not any(f.origin == "agent" for f in inv.findings.values()):
                self._rules_findings(inv)
        else:
            inv.ctx["agent_ok"] = False
            self._rules_findings(inv)

    def _extraction_task(self, inv: Investigation, label: str, mine: list[dict], taint_tc: str) -> str:
        lines = "\n".join(f"- {l['id']} [{l['severity']}]: {l['title']} — {_describe(l, inv.ctx.get('taint'))[:200]}" for l in mine[:14])
        return (
            f"Дело: {inv.title}. {self.p.get('description', '')}\nИсходный адрес: {inv.ctx['seed']}.\n"
            "Вопросы следствия: " + "; ".join(f"{h.id}: {h.question}" for h in inv.hypotheses.values()) + "\n"
            f"Граф построен ({inv.ctx['trace_tc']}), taint-анализ ({taint_tc}).\n"
            f"Фаза ИЗВЛЕЧЕНИЕ. Твоё направление: {label}. Параллельно другой аналитик разбирает другую сторону графа.\n"
            f"Твои зацепки от детекторов:\n{lines or '- (зацепок нет — изучи граф сам)'}\n"
            "Для КАЖДОЙ зацепки уровня critical/high/medium проверь переводы и профили адресов (get_address, list_transfers, "
            "lookup_label — независимые вызовы делай параллельно в одном ходе) и сдай находку (submit_finding с lead_ids, "
            "question_ids, ролью адреса, суммами и временем) или отклони ложную связь (dismiss_lead) с аргументом. "
            "Однотипные зацепки закрывай одной находкой. Вопросы следствия закроет межсистемный аналитик. Затем finish."
        )

    def gate_extraction(self, inv: Investigation) -> tuple[bool, str]:
        if not inv.ctx.get("graph"):
            return False, "граф переводов не построен"
        pending = [l for lid, l in inv.ctx["leads"].items() if lid not in inv.ctx["addressed"]]
        serious = [l for l in pending if SEV_RISK[l["severity"]] >= 3]
        if serious and inv.ctx.get("agent_ok") and inv.ctx.get("coverage_retries", 0) < 1:
            inv.ctx["coverage_retries"] = 1
            return False, "аудит покрытия: не разобраны серьёзные зацепки " + ", ".join(l["id"] for l in serious[:10])
        if pending:
            self._rules_findings(inv, only=[l["id"] for l in pending], origin="coverage_audit" if inv.ctx.get("agent_ok") else "rules")
            if inv.ctx.get("agent_ok"):
                inv.emit("gate", f"Аудит покрытия: {len(pending)} зацепок не разобраны агентом — добавлены по правилам для самопроверки", level="warning")
        g = inv.ctx["graph"]
        return True, f"узлов {len(g['nodes'])}, переводов {len(g['txs'])}, зацепок разобрано: {len(inv.ctx['leads'])}"

    def retry_extraction(self, inv: Investigation, gap: str) -> None:
        pending = [l for lid, l in inv.ctx["leads"].items() if lid not in inv.ctx["addressed"] and SEV_RISK[l["severity"]] >= 3]
        task = (f"Гейт фазы не пройден: {gap}.\nДля КАЖДОЙ зацепки проверь переводы/профили и сдай находку (submit_finding с lead_ids) "
                "или отклони (dismiss_lead) с аргументом. Несколько зацепок одного типа можно закрыть одной находкой (все их id в lead_ids). "
                "Зацепки (с описанием экстрактора):\n"
                + "\n".join(f"- {l['id']}: {l['title']} — {_describe(l, inv.ctx.get('taint'))[:220]}" for l in pending[:12])
                + "\nПотом finish.")
        r = agentic.run_agent(inv, "ИИ-аналитик (доработка по гейту)", ANALYST_SYSTEM, task, self._tools(inv, "extraction"), max_steps=6)
        inv.ctx["agent_ok"] = r.ok and inv.ctx.get("agent_ok")

    # =================================================== 3. CORRELATION
    def correlation(self, inv: Investigation) -> None:
        g = inv.ctx.get("graph")
        if not g:
            return
        beh = next((s for s in inv.ctx["pat"]["signals"] if s["type"] == "activity_window"), None)
        if beh:
            d = beh["details"]
            inv.step(f"Поведенческий профиль: активность {d['window_utc'][0]:02d}–{d['window_utc'][1]:02d} UTC"
                     + (f", вероятный часовой пояс оператора {d['tz_guess']}" if d.get("tz_guess") else ""))
        exits = (inv.ctx.get("taint") or {}).get("exits", {})
        if exits:
            inv.step("Точки вывода по pro-rata: " + "; ".join(f"{g['nodes'][a]['label'] or short(a)} ≈{v:,.0f} USDT"
                                                             for a, v in sorted(exits.items(), key=lambda kv: -kv[1])[:5]))
        if agentic.available(inv) and inv.ctx.get("agent_ok"):
            findings = [{"id": f.id, "title": f.title, "severity": f.severity, "status": f.status} for f in inv.findings.values()]
            task = ("Фаза МЕЖСИСТЕМНЫЙ АНАЛИЗ и TI-обогащение. Сданные находки: " + str(findings)[:3500] + "\n"
                    "Задачи: 1) проследи цепочки от потерпевших до точек вывода (key_paths, taint_summary) и при необходимости "
                    "сдай сводную находку о схеме отмывания с суммами; 2) проверь метки и историю точек вывода (lookup_label, "
                    "fetch_address_history) — это биржа/обменник для запроса или посторонний сервис?; 3) закрой КАЖДЫЙ вопрос "
                    "следствия через resolve_question. Затем finish.")
            r = agentic.run_agent(inv, "ИИ-аналитик (межсистемный)", ANALYST_SYSTEM, task, self._tools(inv, "correlation"), max_steps=6)
            if not r.ok:
                inv.ctx["agent_ok"] = False

    # ===================================================== 4. NARRATIVE
    def narrative(self, inv: Investigation) -> None:
        g, seed = inv.ctx.get("graph"), inv.ctx["seed"]
        if not g:
            return
        payload = [{"id": fid, "type": s["type"], "details": s["details"]} for fid, s in inv.ctx["sig_by_fid"].items()
                   if inv.findings[fid].status != "rejected"]
        verdicts = inv.tool("false_positive_review", critique.review,
                            summarize=lambda v: f"снято {sum(x['verdict'] == 'reject' for x in v)}, понижено {sum(x['verdict'] == 'downgrade' for x in v)}",
                            findings=payload, graph=g, taint_res=inv.ctx["taint"], seed=seed) or []
        tc = inv.last_tool_call
        for v in sorted(verdicts, key=lambda v: {"reject": 0, "downgrade": 1, "upgrade": 2, "keep": 3}[v["verdict"]]):
            inv.critique_finding(v["finding_id"], v["verdict"], v["reason"], new_severity=v.get("new_severity"), new_confidence=v.get("new_confidence"))
            if v["verdict"] != "keep":
                inv.findings[v["finding_id"]].evidence_refs.append(tc)
            inv.pause(0.3)
        llm.llm_critique(inv, {"seed": seed, "labels": {a: n["label"] for a, n in g["nodes"].items() if n["label"]},
                               "taint_exits": inv.ctx["taint"]["exits"]})
        inv.tool("deduplicate_findings", _dedupe, summarize=lambda r: f"дубликатов объединено: {r['merged']}", _kind="meta", inv=inv)
        sig = inv.ctx["sig_by_fid"]
        for hid, q, types in HYPOTHESES:
            h = inv.hypotheses[hid]
            fids = [fid for fid, s in sig.items() if s["type"] in types]
            active = [fid for fid in fids if inv.findings[fid].status != "rejected" and SEV_RISK[inv.findings[fid].severity] >= 2]
            info = [fid for fid in fids if inv.findings[fid].status != "rejected"]
            if h.status != "open":
                if (h.status == "answered" and hid != H_NOISE[0]
                        and not any(inv.findings[f].status != "rejected" for f in h.finding_ids if f in inv.findings)):
                    inv.resolve(hid, "ruled_out", "все подтверждавшие находки сняты самопроверкой", h.finding_ids)
                continue
            if active or (hid == "H5" and info):
                inv.resolve(hid, "answered", "подтверждено находками " + ", ".join(active or info), active or info)
            elif fids:
                inv.resolve(hid, "ruled_out", "сработавшие признаки сняты самопроверкой", fids)
            else:
                inv.resolve(hid, "ruled_out", f"признаки не обнаружены в графе ({len(g['txs'])} переводов, {tc})")
            inv.pause(0.2)
        for h in [h for h in inv.hypotheses.values() if h.source == "llm" and h.status == "open"]:
            inv.resolve(h.id, "undetermined", "гипотеза ИИ требует дополнительных данных (KYC, данные бирж)")
        if inv.hypotheses[H_NOISE[0]].status == "open":
            noise = [fid for fid, s in sig.items() if inv.findings[fid].status == "rejected" or s["type"] in H_NOISE[2]]
            if noise:
                inv.resolve(H_NOISE[0], "answered", f"исключено/переквалифицировано узлов и связей: {len(noise)}", noise)
            else:
                inv.resolve(H_NOISE[0], "ruled_out", "ложных связей не выявлено")

    # ======================================================== 5. REPORT
    def report(self, inv: Investigation) -> None:
        g = inv.ctx.get("graph")
        if not g:
            inv.result["report_md"] = "# Нет данных для отчёта"
            return
        ui = inv.tool("render_graph", _ui_graph, summarize=lambda r: f"{len(r['nodes'])} узлов для визуализации",
                      inv=inv, graph=g, seed=inv.ctx["seed"], taint_res=inv.ctx["taint"])
        inv.result["graph"] = ui
        inv.result["seed"] = inv.ctx["seed"]
        inv.result["taint"] = {k: v for k, v in inv.ctx["taint"].items() if k != "flows"}
        inv.result["paths"] = inv.ctx["paths"]
        inv.result["behavior"] = next((s["details"] for s in inv.ctx["pat"]["signals"] if s["type"] == "activity_window"), None)
        inv.result["bursts"] = next((s["details"]["bursts"] for s in inv.ctx["pat"]["signals"] if s["type"] == "bursts"), [])
        inv.result["data_source"] = inv.ctx["prov"].name
        inv.result["case_meta"] = {"title": inv.title, "description": self.p.get("description", ""), "synthetic": bool(self.p.get("demo"))}
        reqs = inv.tool("draft_requests", draft_requests, summarize=lambda r: f"черновиков запросов: {len(r)}",
                        graph=ui, taint_res=inv.ctx["taint"], seed=inv.ctx["seed"], case_title=inv.title)
        inv.result["requests"] = reqs or []
        ai = llm.llm_report(inv, {"seed": inv.ctx["seed"], "taint": inv.result["taint"], "paths": inv.ctx["paths"][:5],
                                   "behavior": inv.result["behavior"]})
        inv.result["ai_report"] = ai
        inv.result["report_md"] = crypto_markdown(inv.snapshot())
        inv.tool("finalize_report", lambda: {"chars": len(inv.result["report_md"])}, summarize=lambda r: f"справка: {r['chars']} символов", _kind="meta")
        inv.step("Сформированы аналитическая справка и черновики запросов в точки вывода")

    # ================================================= правила (фолбэк)
    def _rules_findings(self, inv: Investigation, only: list[str] | None = None, origin: str = "rules") -> None:
        hyp_by_type = {t: hid for hid, _, types in HYPOTHESES for t in types} | {t: H_NOISE[0] for t in H_NOISE[2]}
        tr = inv.ctx.get("taint")
        for lid, s in inv.ctx["leads"].items():
            if only is not None and lid not in only:
                continue
            arts = s["addresses"][:6] + [f"tx:{h}" for h in s["details"].get("txs", [])[:4]] + ([f"tx:{s['details']['hash']}"] if s["details"].get("hash") else [])
            f = inv.add_finding(title=s["title"], description=_describe(s, tr), severity=s["severity"], confidence=s["confidence"],
                                category=s["category"], evidence_refs=list(s["tc"]), artifacts=arts, entities=s["addresses"][:12],
                                hypothesis_id=hyp_by_type.get(s["type"]), origin=origin, lead_ids=[lid])
            if f:
                inv.ctx["sig_by_fid"][f.id] = s
                inv.ctx["addressed"].add(lid)
            inv.pause(0.2)

    # =========================================================== tools
    def _tools(self, inv: Investigation, phase: str) -> list[AgentTool]:
        g = inv.ctx["graph"]
        nodes, edges = g["nodes"], g["edges"]
        leads = inv.ctx["leads"]
        seed = inv.ctx["seed"]
        prov = inv.ctx["prov"]
        tr = inv.ctx.get("taint") or {}
        hyp_by_type = {t: hid for hid, _, types in HYPOTHESES for t in types} | {t: H_NOISE[0] for t in H_NOISE[2]}

        def node_view(a):
            n = nodes[a]
            return {"address": a, "hop": n["hop"], "label": n["label"], "type": n["type"], "total_tx_onchain": n.get("total_tx"),
                    "in_sum": n.get("in_sum"), "out_sum": n.get("out_sum"), "senders_in_graph": n.get("senders"),
                    "receivers_in_graph": n.get("receivers"), "observed_senders": n.get("observed_senders"),
                    "first_ts": n.get("first_ts"), "last_ts": n.get("last_ts"), "victim_funds_received": round(tr.get("received", {}).get(a, 0), 2)}

        def graph_overview(a):
            hops = Counter(n["hop"] for n in nodes.values())
            top = sorted(nodes, key=lambda x: -(nodes[x].get("in_sum") or 0))[:10]
            return {"seed": seed, "nodes": len(nodes), "edges": len(edges), "transfers": len(g["txs"]), "per_hop": dict(sorted(hops.items())),
                    "labeled": [{"address": x, "label": n["label"], "type": n["type"]} for x, n in nodes.items() if n["label"]][:15],
                    "top_by_inflow": [{"address": x, "hop": nodes[x]["hop"], "in_sum": nodes[x].get("in_sum"), "label": nodes[x]["label"]} for x in top],
                    "truncated": g["truncated"], "data_source": prov.name}

        def resolve(raw) -> str:
            """Адрес из аргумента модели: полный, либо сокращённый «Tr5v9Z…YzDp» (как в сводках) — если однозначен."""
            addr = str(raw or "").strip()
            if addr in nodes:
                return addr
            for sep in ("…", "..."):
                if sep in addr:
                    head, tail = addr.split(sep, 1)
                    hits = [x for x in nodes if x.startswith(head) and x.endswith(tail)]
                    if len(hits) == 1:
                        return hits[0]
            return addr

        def get_address(a):
            addr = resolve(a.get("address"))
            if addr not in nodes:
                raise KeyError(f"адреса {addr} нет в графе — используйте fetch_address_history")
            ins = sorted([e for e in edges if e["target"] == addr], key=lambda e: -e["amount"])
            outs = sorted([e for e in edges if e["source"] == addr], key=lambda e: -e["amount"])
            return {**node_view(addr),
                    "top_senders": [{"from": e["source"], "amount": e["amount"], "count": e["count"], "first": e["first"], "label": nodes[e["source"]]["label"]} for e in ins[:10]],
                    "top_receivers": [{"to": e["target"], "amount": e["amount"], "count": e["count"], "first": e["first"], "label": nodes[e["target"]]["label"]} for e in outs[:10]]}

        def list_transfers(a):
            addr = resolve(a.get("address"))
            d = a.get("direction") or "all"
            lim = max(1, min(int(a.get("limit") or 25), 60))
            rows = [t for t in g["txs"] if (d in ("all", "out") and t["from"] == addr) or (d in ("all", "in") and t["to"] == addr)]
            return {"address": addr, "total": len(rows), "transfers": [{"ts": t["ts"], "from": t["from"], "to": t["to"], "amount": t["amount"],
                                                                       "hash": t["hash"]} for t in rows[:lim]]}

        def fetch_address_history(a):
            addr = resolve(a.get("address"))
            txs = prov.transfers(addr, settings.max_tx_per_address)
            ins = [t for t in txs if t.to == addr]
            outs = [t for t in txs if t.frm == addr]
            return {"address": addr, "source": prov.sources.get(addr), "transfers": len(txs),
                    "in": {"count": len(ins), "sum": round(sum(t.amount for t in ins), 2), "unique_senders": len({t.frm for t in ins})},
                    "out": {"count": len(outs), "sum": round(sum(t.amount for t in outs), 2), "unique_receivers": len({t.to for t in outs})},
                    "first": min((t.ts for t in txs), default=None), "last": max((t.ts for t in txs), default=None),
                    "sample": [t.to_dict() for t in txs[:8]]}

        def lookup_label(a):
            addr = resolve(a.get("address"))
            return {"address": addr, **prov.label(addr)}

        def list_leads(a):
            return {"leads": [_lead_short(l) | {"addressed": lid in inv.ctx["addressed"]} for lid, l in leads.items()],
                    "hint": "подробности — get_lead(lead_id)"}

        def get_lead(a):
            l = leads.get(a.get("lead_id"))
            if not l:
                raise KeyError(f"нет зацепки {a.get('lead_id')}")
            return {**_lead_short(l), "confidence": l["confidence"], "addresses": l["addresses"][:10], "extractor_calls": l["tc"],
                    "details": {k: v for k, v in l["details"].items() if k not in ("bursts",)} if l["type"] != "bursts" else {"bursts": l["details"]["bursts"][:5]},
                    "rule_description": _describe(l, tr)}

        def taint_summary(a):
            return {"stolen_total": tr.get("stolen_total"), "exits": {f"{nodes[x]['label'] or x}": v for x, v in tr.get("exits", {}).items()},
                    "remaining_on_chain": {x: v for x, v in sorted(tr.get("remaining", {}).items(), key=lambda kv: -kv[1])[:10]},
                    "taint_call": inv.ctx.get("taint_tc")}

        def key_paths_tool(a):
            return {"paths": inv.ctx.get("paths", [])[:6], "paths_call": inv.ctx.get("paths_tc")}

        def on_finding(f, a):
            for lid in f.lead_ids:
                inv.ctx["addressed"].add(lid)
            if f.lead_ids:
                # сводная находка по нескольким зацепкам представлена самой серьёзной из них
                l = min((leads[x] for x in f.lead_ids), key=lambda x: (-SEV_RISK[x["severity"]], -x["confidence"]))
                inv.ctx["sig_by_fid"][f.id] = l
                f.entities = f.entities or l["addresses"][:12]
                hid = hyp_by_type.get(l["type"])
                if hid and f.id not in inv.hypotheses[hid].finding_ids:
                    inv.hypotheses[hid].finding_ids.append(f.id)
            f.entities = [e.split(":", 1)[1] if e.startswith("addr:") else e for e in f.entities]

        def on_dismiss(lid, reason, refs):
            l = leads[lid]
            f = inv.add_finding(title=l["title"], description=_describe(l, tr), severity=l["severity"], confidence=l["confidence"],
                                category=l["category"], evidence_refs=list(l["tc"]) + [r for r in refs if not inv.bad_refs([r])],
                                entities=l["addresses"][:12], origin="agent", lead_ids=[lid])
            inv.ctx["addressed"].add(lid)
            if f:
                inv.ctx["sig_by_fid"][f.id] = l
                inv.critique_finding(f.id, "reject", f"[ИИ-аналитик] {reason}", by="llm", new_confidence=0.1)
                return {"ok": True, "finding_id": f.id, "status": "rejected"}
            return {"ok": False, "error": "не удалось зафиксировать"}

        A = {"address": {"type": "string"}}
        ev = [
            AgentTool("graph_overview", "Обзор графа переводов: узлы по хопам, размеченные сервисы, крупнейшие получатели.", {}, [],
                      graph_overview, summarize=lambda r: f"узлов {r['nodes']}, переводов {r['transfers']}"),
            AgentTool("get_address", "Профиль адреса в графе: роль-метка, суммы входа/выхода, контрагенты, полученные средства потерпевших.",
                      A, ["address"], get_address, summarize=lambda r: f"{short(r['address'])}: in {r['in_sum']}, out {r['out_sum']}"),
            AgentTool("list_transfers", "Переводы адреса в графе (in/out/all) с хэшами и временем.",
                      {**A, "direction": {"type": "string", "enum": ["in", "out", "all"]}, "limit": {"type": "integer"}}, ["address"],
                      list_transfers, summarize=lambda r: f"{short(r['address'])}: переводов {r['total']}"),
            AgentTool("fetch_address_history", "Полная история адреса через блокчейн-API (Tronscan/Etherscan → кэш → оффлайн): "
                      "число уникальных отправителей, объёмы — помогает отличить биржу/сервис от дропа.", A, ["address"],
                      fetch_address_history, summarize=lambda r: f"{short(r['address'])}: {r['transfers']} переводов, отправителей {r['in']['unique_senders']}"),
            AgentTool("lookup_label", "Метка адреса (биржа, обменник, миксер, мост) из справочника/API.", A, ["address"], lookup_label,
                      summarize=lambda r: f"{short(r['address'])}: {r.get('label') or 'нет метки'}"),
            AgentTool("list_leads", "Зацепки автоматических детекторов (не факты — требуют проверки).", {}, [], list_leads,
                      summarize=lambda r: f"зацепок: {len(r['leads'])}"),
            AgentTool("get_lead", "Подробности зацепки: адреса, суммы, хэши, описание правила.", {"lead_id": {"type": "string"}}, ["lead_id"],
                      get_lead, summarize=lambda r: f"{r['id']}: {r['title'][:60]}"),
        ]
        if phase == "correlation":
            ev += [AgentTool("taint_summary", "Pro-rata (haircut) трассировка средств потерпевших: сколько дошло до каждой точки вывода.",
                             {}, [], taint_summary, summarize=lambda r: f"похищено {r['stolen_total']}"),
                   AgentTool("key_paths", "Ключевые цепочки от исходного адреса до точек вывода с долей средств потерпевших.", {}, [],
                             key_paths_tool, summarize=lambda r: f"цепочек: {len(r['paths'])}")]
        return ev + agentic.common_tools(inv, on_finding=on_finding, on_dismiss=on_dismiss, leads=leads)


def _dedupe(inv: Investigation) -> dict:
    seen: dict[tuple, str] = {}
    merged = 0
    for f in list(inv.findings.values()):
        if f.status == "rejected" or not f.lead_ids:
            continue
        key = tuple(sorted(f.lead_ids))
        if key in seen:
            inv.critique_finding(f.id, "reject", f"дубликат {seen[key]} (те же зацепки {', '.join(key)})", by="audit")
            merged += 1
        else:
            seen[key] = f.id
    return {"merged": merged}


def _describe(s: dict, tr: dict | None) -> str:
    d, t = s["details"], s["type"]
    rec = (tr or {}).get("received", {})
    if t == "collector":
        return (f"Адрес {d['address']} получил {d['amount']:,.2f} USDT от {d['senders']} отправителей в графе "
                f"(всего наблюдалось {d['observed_senders']}) за {d['days']} дн. Метка: {d['label'] or 'нет'}; всего операций: {d.get('total_tx') or 'н/д'}.")
    if t == "splitting":
        return f"{d['count']} исходящих переводов на {len(d['receivers'])} адресов: " + ", ".join(d["receivers"][:8])
    if t == "structuring":
        return f"Суммы {', '.join(f'{x:,.0f}' for x in d['amounts'])} — чуть ниже порога {d['threshold']:,} USDT (вероятный обход порогов мониторинга)."
    if t == "transit":
        return f"Вход {d['in_sum']:,.2f} / выход {d['out_sum']:,.2f} USDT; медианное время удержания {d['median_hold_h']} ч. Средств потерпевших: ≈{rec.get(d['address'], 0):,.0f} USDT."
    if t == "exit_point":
        return (f"{d['label']}: {d['count']} поступлений на {d['amount']:,.2f} USDT ({d['first']} — {d['last']} UTC), "
                f"из них средств потерпевших ≈{rec.get(d['address'], 0):,.0f} USDT. Адрес: {d['address']}")
    if t == "obfuscation":
        return f"{d['label']}: {d['count']} поступлений на {d['amount']:,.2f} USDT. Адрес: {d['address']}"
    if t == "bursts":
        return "; ".join(f"{b['address']}: {b['count']} переводов {b['start']}–{b['end'][11:]} на {b['amount']:,.0f} USDT" for b in d["bursts"][:5])
    if t == "activity_window":
        return f"Окно {d['window_utc'][0]:02d}:00–{d['window_utc'][1]:02d}:00 UTC по {d['total']} операциям" + (
            f"; при рабочем дне с 09:00 оператор вероятно в часовом поясе {d['tz_guess']}" if d.get("tz_guess") else "")
    if t == "public_source":
        return f"{d['count']} переводов на {d['amount']:,.2f} USDT с адреса {d['address']}."
    if t == "tiny_inflow":
        return f"{d['amount']} USDT с {d['from']} (tx {d['hash'][:16]}…)."
    if t == "downstream_link":
        return f"{d['amount']:,.2f} USDT {d['from']} → {d['to']} в {d['ts']} UTC."
    return s["title"]


ROLE_COLORS = {"seed": "Сборщик (исходный адрес)", "victim": "Потерпевший", "public": "Публичный сервис", "drop": "Дроп (транзит)",
               "consolidation": "Консолидация", "exit": "Точка вывода", "obfuscation": "Миксер / мост", "excluded": "Исключён самопроверкой",
               "recipient": "Получатель", "service": "Сервис (вероятно)"}


def _ui_graph(inv: Investigation, graph: dict, seed: str, taint_res: dict) -> dict:
    nodes = graph["nodes"]
    rec = taint_res["received"]
    transit = set(inv.ctx["pat"]["transit"])
    excluded_edges = set()
    excluded_nodes = set()
    node_findings: dict[str, list[str]] = {}
    for f in inv.findings.values():
        for a in f.entities:
            if a in nodes and f.id not in node_findings.get(a, []):
                node_findings.setdefault(a, []).append(f.id)
    for fid, s in inv.ctx["sig_by_fid"].items():
        f = inv.findings[fid]
        for a in s["addresses"]:
            if fid not in node_findings.get(a, []):
                node_findings.setdefault(a, []).append(fid)
        if f.status == "rejected" and s["type"] == "downstream_link":
            excluded_edges.add((s["details"]["from"], s["details"]["to"]))
            excluded_nodes.add(s["details"]["to"])
        if f.status == "rejected" and s["type"] == "tiny_inflow":
            excluded_edges.add((s["details"]["from"], seed))
            excluded_nodes.add(s["details"]["from"])
    out_nodes = []
    for a, n in nodes.items():
        senders_transit = sum(1 for e in graph["edges"] if e["target"] == a and e["source"] in transit)
        if a == seed:
            role, risk = "seed", 95
        elif a in excluded_nodes:
            role, risk = "excluded", 0
        elif n["hop"] == -1:
            role, risk = ("public", 5) if n["type"] == "exchange" else ("victim", 10)
        elif n["type"] in ("exchange_deposit", "otc", "exchange"):
            role, risk = "exit", 70
        elif n["type"] in ("mixer", "bridge"):
            role, risk = "obfuscation", 80
        elif (n.get("total_tx") or 0) >= critique.PUBLIC_TX_THRESHOLD:
            role, risk = "service", 25
        elif senders_transit >= 2:
            role, risk = "consolidation", 88
        elif a in transit:
            role, risk = "drop", 80
        else:
            role, risk = "recipient", 40 if rec.get(a, 0) > 0 else 15
        out_nodes.append({**{k: v for k, v in n.items() if k not in ()}, "role": role, "role_ru": ROLE_COLORS[role], "risk": risk,
                          "tainted": round(rec.get(a, 0), 2), "short": short(a), "findings": node_findings.get(a, [])})
    flows = {}
    for fl in taint_res["flows"]:
        flows[(fl["from"], fl["to"])] = flows.get((fl["from"], fl["to"]), 0) + fl["tainted"]
    out_edges = []
    for e in graph["edges"]:
        key = (e["source"], e["target"])
        out_edges.append({**{k: v for k, v in e.items() if k != "txs"}, "txs": e["txs"][:30], "tainted": round(flows.get(key, 0), 2),
                          "excluded": key in excluded_edges})
    return {"nodes": out_nodes, "edges": out_edges, "roles": ROLE_COLORS}
