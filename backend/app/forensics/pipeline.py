"""Режим 1 — Digital Forensics: фазы Mulder поверх общего движка.

С ИИ: детерминированные детекторы работают как экстракторы «зацепок» (L-xx), а ИИ-аналитик в агентном
цикле сам ищет по логам, делает пивоты по сущностям, читает контекст строк, сдаёт находки со ссылками на
TC-xxx и отклоняет шум. Без ИИ (или при сбое модели) те же зацепки превращаются в находки по правилам.
"""
from __future__ import annotations

import base64
import hashlib
import re
from collections import Counter

from ..agent import agentic, llm
from ..agent.agentic import AgentTool
from ..agent.engine import Investigation
from ..reports.render import forensic_markdown
from . import critique, detectors
from .parsers import load_artifacts, parse_artifacts

HYPOTHESES = [
    ("H1", "Был ли получен несанкционированный доступ (подбор пароля, эксплуатация веб-приложения)?",
     {"bruteforce_success", "bruteforce", "fail_then_success", "webshell", "sqli", "traversal", "web_scan", "ssh_probe", "few_failures"}),
    ("H2", "Повышал ли злоумышленник привилегии и получал ли доступ к учётным данным?", {"priv_esc", "cmd_cred_access"}),
    ("H3", "Закрепился ли злоумышленник (новые учётные записи, cron, SSH-ключи, службы)?",
     {"new_user", "cmd_persistence_cron", "cmd_persistence_ssh", "cron_tmp_exec", "cmd_account", "persistence"}),
    ("H4", "Есть ли загрузка инструментов и канал управления извне (C2)?", {"beacon", "cmd_download_exec", "cmd_exec_tmp", "download_exec"}),
    ("H5", "Была ли утечка данных за периметр?", {"large_outbound", "cmd_exfil", "cmd_collection"}),
    ("H6", "Предпринимались ли действия по сокрытию следов?", {"cmd_antiforensics", "antiforensics"}),
]
H_NOISE = ("H7", "Не являются ли массовые обращения, сканирования и крупные передачи шумом легитимных сервисов (мониторинг, роботы, бэкап)?")
SEV_RISK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
# направления параллельной экстракции: (название, экстракторы)
EXTRACTION_TRACKS = [
    ("периметр: веб и SSH", {"extract_web_attacks", "extract_auth_events"}),
    ("хост и сеть: команды, cron, трафик", {"extract_command_activity", "extract_network_flows"}),
]

ANALYST_SYSTEM = (
    "Ты — ИИ-аналитик цифровой криминалистики (DFIR) подразделения по борьбе с киберпреступностью. Ты расследуешь "
    "инцидент по выгрузкам логов. У тебя есть инструменты: поиск по логам, контекст строки, пивот по сущности, "
    "зацепки от автоматических экстракторов (L-xx). Зацепки — это НЕ факты, а подсказки: проверь каждую по сырым "
    "записям, затем сдай находку (submit_finding) или отклони (dismiss_lead). Ищи и то, чего экстракторы не нашли: "
    "иди по следу атакующего (IP → учётка → команды → файлы → сетевые соединения). Мысли как следователь: "
    "хронология, причинность, кто/что/когда/откуда."
)


def _lead_view(l: dict, full: bool = False) -> dict:
    v = {"id": l["id"], "type": l["type"], "title": l["title"], "severity": l["severity"], "confidence": l["confidence"],
         "entities": l["entities"][:8], "first": l["first"], "last": l["last"], "extractor_call": l["tc"][0]}
    if full:
        v |= {"samples": l["samples"][:5], "record_refs": l["refs"][:12], "details": {k: v2 for k, v2 in l["details"].items() if k != "hour"}}
    return v


class ForensicsPipeline:
    mode = "forensics"

    def __init__(self, files: list[tuple[str, bytes]], meta: dict | None = None):
        self.files = files
        self.meta = meta or {}

    # ======================================================= 1. CATALOG
    def catalog(self, inv: Investigation) -> None:
        arts = inv.tool("validate_artifacts", load_artifacts,
                        summarize=lambda a: f"{len(a)} файл(ов), {sum(len(x.data) for x in a) / 1024:.0f} КБ, SHA-256 зафиксированы",
                        files=self.files)
        if arts is None:
            reason = inv.audit.get(inv.last_tool_call, {}).get("error") or "неизвестная причина"
            raise ValueError(f"Входные файлы не прошли валидацию: {reason.removeprefix('ValidationError: ')}")
        inv.ctx["arts"] = arts
        inv.result["evidence"] = [{"file": a.name, "sha256": a.sha256, "size": len(a.data)} for a in arts]
        res = inv.tool("index_sources", parse_artifacts,
                       summarize=lambda r: f"{len(r[0])} записей нормализовано и проиндексировано, источников: {len(r[1])}",
                       arts=arts)
        if res is None:
            return
        records, manifest = res
        inv.ctx["records"], inv.ctx["parse_tc"] = records, inv.last_tool_call
        inv.ctx["by_ref"] = {r.ref: r for r in records}
        inv.result["manifest"] = manifest
        ts = [r.ts for r in records if r.ts]
        kinds = Counter(r.kind for r in records)
        if ts:
            inv.step(f"Каталог: системы/журналы — " + ", ".join(f"{k}={v}" for k, v in kinds.items()) +
                     f"; охват {min(ts):%Y-%m-%d %H:%M} — {max(ts):%Y-%m-%d %H:%M} UTC")
        inv.pause()
        for hid, q, _ in HYPOTHESES:
            inv.add_hypothesis(hid, q)
            inv.pause(0.2)
        inv.add_hypothesis(*H_NOISE)
        llm.llm_plan(inv, {
            "mode": "digital_forensics", "case_description": self.meta.get("description", ""),
            "sources": [{**m, "preview": next((a.data[:400].decode("utf-8", "replace") for a in arts if a.name == m["file"]), "")} for m in manifest],
            "existing_hypotheses": [q for _, q, _ in HYPOTHESES] + [H_NOISE[1]],
        })

    # ==================================================== 2. EXTRACTION
    def extraction(self, inv: Investigation) -> None:
        records = inv.ctx.get("records", [])
        signals: list[dict] = []
        sessions = []
        for name, fn, label in [
            ("extract_auth_events", detectors.detect_auth, "аутентификация"),
            ("extract_web_attacks", detectors.detect_web, "веб-запросы"),
            ("extract_command_activity", detectors.detect_commands, "команды и планировщик"),
            ("extract_network_flows", detectors.detect_network, "сетевые потоки"),
        ]:
            inv.pause(0.4)
            out = inv.tool(name, fn, summarize=lambda o, l=label: f"{l}: зацепок {len(o['signals'])}", records=records)
            if not out:
                continue
            for s in out["signals"]:
                s["tc"] = inv.last_tool_call
                s["extractor"] = name
            signals += out["signals"]
            sessions += out.get("sessions", [])
            if name == "extract_web_attacks":
                inv.result["web_stats"] = out["per_ip"]
        leads = {}
        for i, s in enumerate(sorted(signals, key=lambda x: (SEV_RISK[x["severity"]] * -1, x["first"] or "")), 1):
            lid = f"L-{i:02d}"
            s["lead_id"] = lid
            leads[lid] = {**s, "id": lid, "tc": [s["tc"], inv.ctx["parse_tc"]]}
        inv.ctx.update(signals=signals, sessions=sessions, leads=leads, sig_by_fid={}, addressed=set())
        inv.step(f"Экстракторы выдали {len(leads)} зацепок для проверки аналитиком")

        if agentic.available(inv):
            # Как в Mulder: экстракция по источникам идёт параллельно — два аналитика по своим направлениям,
            # каждый со своим списком зацепок; цепочку между системами собирает межсистемный аналитик (фаза 3).
            specs = []
            for label, extractors in EXTRACTION_TRACKS:
                mine = [l for l in leads.values() if l.get("extractor") in extractors]
                if mine:
                    specs.append(agentic.AgentSpec(f"ИИ-аналитик · {label}", ANALYST_SYSTEM, self._extraction_task(inv, label, mine),
                                                   self._tools(inv, phase="extraction"), max_steps=6))
            if not specs:
                specs.append(agentic.AgentSpec("ИИ-аналитик", ANALYST_SYSTEM, self._extraction_task(inv, "все источники", []),
                                               self._tools(inv, phase="extraction"), max_steps=5))
            results = agentic.run_agents(inv, specs)
            inv.ctx["agent_ok"] = any(r.ok for r in results)
            if not inv.ctx["agent_ok"] and not any(f.origin == "agent" for f in inv.findings.values()):
                self._rules_findings(inv)
        else:
            inv.ctx["agent_ok"] = False
            self._rules_findings(inv)

    def _extraction_task(self, inv: Investigation, label: str, mine: list[dict]) -> str:
        lines = "\n".join(f"- {l['id']} [{l['severity']}]: {l['title']} — {_describe(l)[:180]}" for l in mine[:14])
        return (
            f"Дело: {inv.title}. {self.meta.get('description', '')}\n"
            "Вопросы следствия: " + "; ".join(f"{h.id}: {h.question}" for h in inv.hypotheses.values()) + "\n"
            f"Источники проиндексированы (вызов {inv.ctx['parse_tc']}).\n"
            f"Фаза ИЗВЛЕЧЕНИЕ. Твоё направление: {label}. Параллельно другой аналитик разбирает остальные источники.\n"
            f"Твои зацепки от экстракторов:\n{lines or '- (зацепок нет — просмотри источники сам)'}\n"
            "Для КАЖДОЙ зацепки уровня critical/high/medium проверь сырые записи (search_logs, get_context, pivot — "
            "независимые вызовы делай параллельно в одном ходе) и сдай находку (submit_finding с lead_ids и question_ids) "
            "или отклони как шум (dismiss_lead) с аргументом. Однотипные зацепки закрывай одной находкой. "
            "Вопросы следствия закроет межсистемный аналитик. Затем finish."
        )

    def gate_extraction(self, inv: Investigation) -> tuple[bool, str]:
        """Extraction gate + аудит покрытия (coverage audit в Mulder): все серьёзные зацепки разобраны."""
        if not inv.ctx.get("records"):
            return False, "нет проиндексированных источников"
        pending = [l for lid, l in inv.ctx["leads"].items() if lid not in inv.ctx["addressed"]]
        serious = [l for l in pending if SEV_RISK[l["severity"]] >= 3]
        if serious and inv.ctx.get("agent_ok") and inv.ctx.get("coverage_retries", 0) < 1:
            inv.ctx["coverage_retries"] = inv.ctx.get("coverage_retries", 0) + 1
            return False, "аудит покрытия: не разобраны серьёзные зацепки " + ", ".join(l["id"] for l in serious[:10])
        if pending:
            self._rules_findings(inv, only=[l["id"] for l in pending], origin="coverage_audit" if inv.ctx.get("agent_ok") else "rules")
            if inv.ctx.get("agent_ok"):
                inv.emit("gate", f"Аудит покрытия: {len(pending)} зацепок не разобраны агентом — добавлены по правилам для самопроверки",
                         level="warning")
        n = len([k for k, v in inv.audit.items() if v.get("status") == "ok" and v.get("kind", "evidence") == "evidence"])
        return True, f"источников: {len(inv.result.get('manifest', []))}, вызовов-улик: {n}, зацепок разобрано: {len(inv.ctx['leads'])}"

    def retry_extraction(self, inv: Investigation, gap: str) -> None:
        pending = [l for lid, l in inv.ctx["leads"].items() if lid not in inv.ctx["addressed"] and SEV_RISK[l["severity"]] >= 3]
        task = (f"Гейт фазы не пройден: {gap}.\nДля КАЖДОЙ из этих зацепок проверь сырые записи и либо сдай находку "
                f"(submit_finding с lead_ids), либо отклони (dismiss_lead) с аргументом. "
                "Несколько однотипных зацепок можно закрыть одной находкой (все id в lead_ids). Зацепки:\n"
                + "\n".join(f"- {l['id']}: {l['title']} — {_describe(l)[:200]}" for l in pending[:12])
                + "\nПотом вызови finish.")
        r = agentic.run_agent(inv, "ИИ-аналитик (доработка по гейту)", ANALYST_SYSTEM, task, self._tools(inv, phase="extraction"), max_steps=6)
        inv.ctx["agent_ok"] = r.ok and inv.ctx.get("agent_ok")

    # =================================================== 3. CORRELATION
    def correlation(self, inv: Investigation) -> None:
        records, signals = inv.ctx.get("records", []), inv.ctx.get("signals", [])
        corr = inv.tool("correlate_sources", detectors.correlate,
                        summarize=lambda c: f"внешних IP в ≥2 источниках: {len(c['multi_source_ips'])}",
                        records=records, signals=signals)
        inv.ctx["corr"], inv.ctx["corr_tc"] = corr or {}, inv.last_tool_call
        if corr and corr["multi_source_ips"]:
            for ip, srcs in corr["multi_source_ips"].items():
                inv.step(f"Сквозная корреляция: {ip} встречается в {', '.join(srcs)}")
        if corr and corr["attack_window"][0]:
            inv.step(f"Окно активности злоумышленника: {corr['attack_window'][0]} — {corr['attack_window'][1]} UTC")
        host = self.meta.get("host") or _guess_host(records)
        graph = inv.tool("build_entity_graph", detectors.build_entity_graph,
                         summarize=lambda g: f"узлов {len(g['nodes'])}, связей {len(g['edges'])}",
                         signals=signals, sessions=inv.ctx.get("sessions", []), host=host,
                         host_ip=self.meta.get("host_ip") or _guess_host_ip(records))
        inv.result["graph"] = graph or {"nodes": [], "edges": []}
        if agentic.available(inv) and inv.ctx.get("agent_ok"):
            findings = [{"id": f.id, "title": f.title, "severity": f.severity, "status": f.status, "first": f.first_seen}
                        for f in inv.findings.values()]
            task = (
                "Фаза МЕЖСИСТЕМНЫЙ АНАЛИЗ. Сданные находки: " + str(findings)[:3500] + "\n"
                f"Корреляция источников ({inv.ctx['corr_tc']}): {corr}\n"
                "Задачи: 1) восстанови цепочку атаки между системами (веб → SSH → команды → сеть), при необходимости сдай "
                "сводную находку о цепочке; 2) обогати ключевые индикаторы (enrich_indicator) и проставь MITRE ATT&CK; "
                "3) закрой КАЖДЫЙ вопрос следствия через resolve_question (answered — с finding_ids; ruled_out — с evidence_refs "
                "проверки). Затем finish."
            )
            r = agentic.run_agent(inv, "ИИ-аналитик (межсистемный)", ANALYST_SYSTEM, task, self._tools(inv, phase="correlation"), max_steps=6)
            if not r.ok:
                inv.ctx["agent_ok"] = False

    # ===================================================== 4. NARRATIVE
    def narrative(self, inv: Investigation) -> None:
        records = inv.ctx.get("records", [])
        sig_by_fid = inv.ctx.get("sig_by_fid", {})
        ctx = {
            "multi_source_ips": inv.ctx.get("corr", {}).get("multi_source_ips", {}),
            "cron_lines": [r.raw for r in records if r.kind == "cron"],
            "commands": [r.raw for r in records if r.kind == "shell"],
        }
        payload = [{"id": fid, "type": s["type"], "details": s["details"], "severity": inv.findings[fid].severity,
                    "confidence": inv.findings[fid].confidence} for fid, s in sig_by_fid.items() if inv.findings[fid].status != "rejected"]
        verdicts = inv.tool("false_positive_review", critique.review,
                            summarize=lambda v: f"вердиктов {len(v)}: снято {sum(x['verdict'] == 'reject' for x in v)}, "
                                                f"понижено {sum(x['verdict'] == 'downgrade' for x in v)}, повышено {sum(x['verdict'] == 'upgrade' for x in v)}",
                            findings=payload, context=ctx) or []
        review_tc = inv.last_tool_call
        for v in sorted(verdicts, key=lambda v: {"reject": 0, "downgrade": 1, "upgrade": 2, "keep": 3}[v["verdict"]]):
            inv.critique_finding(v["finding_id"], v["verdict"], v["reason"], by="rules",
                                 new_severity=v.get("new_severity"), new_confidence=v.get("new_confidence"))
            if v["verdict"] != "keep":
                inv.findings[v["finding_id"]].evidence_refs.append(review_tc)
            inv.pause(0.3)
        llm.llm_critique(inv, {"host": self.meta.get("host"), "attack_window": inv.ctx.get("corr", {}).get("attack_window")})
        inv.tool("deduplicate_findings", _dedupe, summarize=lambda r: f"дубликатов объединено: {r['merged']}", _kind="meta", inv=inv)
        self._resolve_hypotheses(inv, review_tc)

    def _resolve_hypotheses(self, inv: Investigation, review_tc: str) -> None:
        kinds = {r.kind for r in inv.ctx.get("records", [])}
        sig_by_fid = inv.ctx.get("sig_by_fid", {})
        for hid, q, types in HYPOTHESES:
            h = inv.hypotheses[hid]
            fids = [fid for fid, s in sig_by_fid.items() if s["type"] in types]
            active = [fid for fid in fids if inv.findings[fid].status != "rejected" and SEV_RISK[inv.findings[fid].severity] >= 2]
            if h.status != "open":
                # ИИ уже решил вопрос — проверяем, не опровергла ли самопроверка его основание
                if (h.status == "answered" and hid != H_NOISE[0]
                        and not any(inv.findings[f].status != "rejected" for f in h.finding_ids if f in inv.findings)):
                    inv.resolve(hid, "ruled_out", "все подтверждавшие находки сняты самопроверкой", h.finding_ids)
                continue
            if active:
                inv.resolve(hid, "answered", "подтверждено находками " + ", ".join(active), active)
            elif fids:
                inv.resolve(hid, "ruled_out", "все сработавшие индикаторы сняты самопроверкой как шум/легитимная активность", fids)
            elif kinds:
                inv.resolve(hid, "ruled_out", f"признаки не обнаружены в {len(inv.ctx.get('records', []))} записях (проверено инструментами {inv.ctx.get('parse_tc')}…{review_tc})")
            inv.pause(0.2)
        for h in [h for h in inv.hypotheses.values() if h.source == "llm" and h.status == "open"]:
            inv.resolve(h.id, "undetermined", "гипотеза ИИ-планировщика не закрыта аналитиком — требуются дополнительные данные")
        if inv.hypotheses[H_NOISE[0]].status == "open":
            noise = [f.id for f in inv.findings.values() if f.status == "rejected" or any(c["verdict"] == "downgrade" for c in f.critique)]
            if noise:
                inv.resolve(H_NOISE[0], "answered", f"отсеяно как шум/легитимная активность: {len(noise)} находок", noise)
            else:
                inv.resolve(H_NOISE[0], "ruled_out", "легитимного шума среди сработок не выявлено")

    # ======================================================== 5. REPORT
    def report(self, inv: Investigation) -> None:
        records = inv.ctx.get("records", [])
        tl = inv.tool("build_timeline", _timeline, summarize=lambda t: f"{len(t)} ключевых событий", inv=inv, records=records)
        inv.result["timeline"] = tl or []
        iocs = inv.tool("extract_iocs", _iocs, summarize=lambda i: f"{len(i)} индикаторов компрометации", inv=inv, records=records)
        inv.result["iocs"] = iocs or []
        inv.result["case_meta"] = self.meta
        mitre = Counter(m for f in inv.active_findings() for m in f.mitre)
        inv.result["mitre"] = [{"id": k, "count": v} for k, v in mitre.most_common()]
        ai = llm.llm_report(inv, {"host": self.meta.get("host"), "iocs": (iocs or [])[:30],
                                   "attack_window": inv.ctx.get("corr", {}).get("attack_window")})
        inv.result["ai_report"] = ai
        inv.result["report_md"] = forensic_markdown(inv.snapshot())
        inv.tool("finalize_report", lambda: {"chars": len(inv.result["report_md"])}, summarize=lambda r: f"справка: {r['chars']} символов", _kind="meta")
        inv.step("Аналитическая справка сформирована (Markdown / JSON / печать)")

    # ================================================= правила (фолбэк)
    def _rules_findings(self, inv: Investigation, only: list[str] | None = None, origin: str = "rules") -> None:
        hyp_by_type = {t: hid for hid, _, types in HYPOTHESES for t in types}
        for lid, s in sorted(inv.ctx["leads"].items(), key=lambda kv: kv[1]["first"] or ""):
            if only is not None and lid not in only:
                continue
            f = inv.add_finding(title=s["title"], description=_describe(s), severity=s["severity"], confidence=s["confidence"],
                                category=s["category"], evidence_refs=list(s["tc"]),
                                artifacts=[f"{ref}" for ref in s["refs"][:4]] + s["samples"][:3],
                                entities=s["entities"], mitre=s["mitre"], first_seen=s["first"], last_seen=s["last"],
                                hypothesis_id=hyp_by_type.get(s["type"]), origin=origin, lead_ids=[lid])
            if f:
                inv.ctx["sig_by_fid"][f.id] = s
                inv.ctx["addressed"].add(lid)
            inv.pause(0.2)

    # =========================================================== tools
    def _tools(self, inv: Investigation, phase: str) -> list[AgentTool]:
        records = inv.ctx.get("records", [])
        by_ref = inv.ctx.get("by_ref", {})
        leads = inv.ctx.get("leads", {})
        hyp_by_type = {t: hid for hid, _, types in HYPOTHESES for t in types}

        def row(r):
            return {"ref": r.ref, "ts": r.iso(), "kind": r.kind, "raw": r.raw[:300]}

        def list_sources(a):
            return {"sources": inv.result.get("manifest", []),
                    "kinds": dict(Counter(r.kind for r in records)), "index_call": inv.ctx.get("parse_tc")}

        def list_leads(a):
            ms = a.get("min_severity") or "info"
            return {"leads": [{"id": lid, "title": l["title"][:110], "severity": l["severity"], "first": l["first"],
                               "addressed": lid in inv.ctx["addressed"]} for lid, l in leads.items()
                              if SEV_RISK[l["severity"]] >= SEV_RISK.get(ms, 0)],
                    "hint": "подробности — get_lead(lead_id)"}

        def get_lead(a):
            l = leads.get(a.get("lead_id"))
            if not l:
                raise KeyError(f"нет зацепки {a.get('lead_id')}")
            return _lead_view(l, full=True)

        def search_logs(a):
            q = str(a.get("query") or "")
            limit = max(1, min(int(a.get("limit") or 25), 60))
            src, kind = a.get("source"), a.get("kind")
            try:
                rx = re.compile(q, re.I) if a.get("regex") else None
            except re.error as e:
                raise ValueError(f"некорректное регулярное выражение: {e}") from e
            hits = [r for r in records if (not src or r.source == src) and (not kind or r.kind == kind)
                    and ((rx.search(r.raw)) if rx else (q.lower() in r.raw.lower()))]
            return {"query": q, "total": len(hits), "by_source": dict(Counter(r.source for r in hits)),
                    "first": hits[0].iso() if hits else None, "last": hits[-1].iso() if hits else None,
                    "rows": [row(r) for r in (hits[:limit // 2] + hits[-(limit - limit // 2):] if len(hits) > limit else hits)]}

        def get_context(a):
            ref = str(a.get("ref") or "")
            r = by_ref.get(ref)
            if not r:
                raise KeyError(f"нет записи {ref}")
            n = max(1, min(int(a.get("window") or 4), 15))
            same = [x for x in records if x.source == r.source]
            i = same.index(r)
            return {"ref": ref, "rows": [row(x) for x in same[max(0, i - n): i + n + 1]]}

        def pivot(a):
            v = str(a.get("value") or "").strip()
            if len(v) < 3:
                raise ValueError("слишком короткое значение для пивота")
            hits = [r for r in records if v.lower() in r.raw.lower()]
            per = {}
            for r in hits:
                p = per.setdefault(r.source, {"count": 0, "first": r.iso(), "last": r.iso(), "kinds": Counter()})
                p["count"] += 1
                p["last"] = r.iso()
                p["kinds"][r.kind] += 1
            return {"value": v, "total": len(hits), "per_source": {k: {**p, "kinds": dict(p["kinds"])} for k, p in per.items()},
                    "sample": [row(r) for r in hits[:6] + hits[-4:]] if len(hits) > 10 else [row(r) for r in hits],
                    "related_leads": [lid for lid, l in leads.items() if any(v in e for e in l["entities"])]}

        def enrich_indicator(a):
            v = str(a.get("value") or "").strip()
            out = {"value": v}
            if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", v):
                out["ip_class"] = detectors.ip_class(v)
                out["published_crawler_range"] = next((bot for bot, nets in critique.CRAWLER_NETS.items() if critique._in_nets(v, nets)), None)
                out["documentation_range_RFC5737"] = any(v.startswith(p) for p in ("192.0.2.", "198.51.100.", "203.0.113."))
                uas = Counter()
                for r in records:
                    if r.kind == "web" and v in r.raw:
                        uas[str(r.fields.get("ua") or r.fields.get("user_agent") or "")[:80]] += 1
                out["user_agents_seen"] = dict(uas.most_common(3))
                out["internal_scanner_ua"] = any(critique.INTERNAL_SCANNERS.search(u) for u in uas)
                out["multi_source"] = inv.ctx.get("corr", {}).get("multi_source_ips", {}).get(v)
                out["note"] = "оффлайн-обогащение: внешние TI-сервисы (VirusTotal, AbuseIPDB) не вызываются — данные дела не покидают контур"
            else:
                out["note"] = "тип индикатора не IP: проверьте хэш/домен во внутренней базе"
            return out

        def on_finding(f, a):
            for lid in f.lead_ids:
                inv.ctx["addressed"].add(lid)
            if f.lead_ids:
                # сводная находка по нескольким зацепкам представлена самой серьёзной из них
                l = min((leads[x] for x in f.lead_ids), key=lambda x: (-SEV_RISK[x["severity"]], -x["confidence"]))
                inv.ctx["sig_by_fid"][f.id] = l
                f.first_seen = f.first_seen or l["first"]
                f.last_seen = f.last_seen or l["last"]
                f.entities = f.entities or l["entities"]
                f.mitre = f.mitre or l["mitre"]
                f.artifacts = f.artifacts or (l["refs"][:4] + l["samples"][:3])
                hid = hyp_by_type.get(l["type"])
                if hid and f.id not in inv.hypotheses[hid].finding_ids:
                    inv.hypotheses[hid].finding_ids.append(f.id)

        def on_dismiss(lid, reason, refs):
            l = leads[lid]
            f = inv.add_finding(title=l["title"], description=_describe(l), severity=l["severity"], confidence=l["confidence"],
                                category=l["category"], evidence_refs=list(l["tc"]) + [r for r in refs if not inv.bad_refs([r])],
                                artifacts=l["refs"][:4] + l["samples"][:3], entities=l["entities"], mitre=l["mitre"],
                                first_seen=l["first"], last_seen=l["last"], origin="agent", lead_ids=[lid])
            inv.ctx["addressed"].add(lid)
            if f:
                inv.ctx["sig_by_fid"][f.id] = l
                inv.critique_finding(f.id, "reject", f"[ИИ-аналитик] {reason}", by="llm", new_confidence=0.1)
                return {"ok": True, "finding_id": f.id, "status": "rejected"}
            return {"ok": False, "error": "не удалось зафиксировать"}

        S = {"type": "string"}
        ev = [
            AgentTool("list_sources", "Каталог проиндексированных источников: файлы, типы журналов, число записей.", {}, [], list_sources,
                      summarize=lambda r: f"источников: {len(r['sources'])}"),
            AgentTool("list_leads", "Зацепки от автоматических экстракторов (не факты — требуют проверки).",
                      {"min_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]}}, [], list_leads,
                      summarize=lambda r: f"зацепок: {len(r['leads'])}"),
            AgentTool("get_lead", "Подробности зацепки: примеры сырых строк, ссылки на записи, параметры.", {"lead_id": S}, ["lead_id"], get_lead,
                      summarize=lambda r: f"{r['id']}: {r['title'][:60]}"),
            AgentTool("search_logs", "Полнотекстовый поиск по всем записям (подстрока или regex). Возвращает число совпадений по источникам и строки.",
                      {"query": S, "regex": {"type": "boolean"}, "source": {"type": "string", "description": "имя файла, необязательно"},
                       "kind": {"type": "string", "enum": ["auth", "web", "shell", "cron", "syslog", "netflow", "winevent", "generic"]},
                       "limit": {"type": "integer"}}, ["query"], search_logs,
                      summarize=lambda r: f"«{r['query'][:40]}»: совпадений {r['total']}"),
            AgentTool("get_context", "Соседние записи вокруг строки (ref вида file:line).", {"ref": S, "window": {"type": "integer"}}, ["ref"],
                      get_context, summarize=lambda r: f"контекст {r['ref']}: {len(r['rows'])} строк"),
            AgentTool("pivot", "Пивот по сущности (IP, логин, путь, домен): где и когда встречается во всех источниках.",
                      {"value": S}, ["value"], pivot, summarize=lambda r: f"{r['value'][:40]}: {r['total']} упоминаний в {len(r['per_source'])} ист."),
        ]
        if phase == "correlation":
            ev.append(AgentTool("enrich_indicator", "TI-обогащение индикатора (оффлайн): класс адреса, диапазоны поисковых роботов, "
                                "User-Agent, присутствие в нескольких источниках.", {"value": S}, ["value"], enrich_indicator,
                                summarize=lambda r: f"{r['value']}: {r.get('ip_class', 'n/a')}"))
        return ev + agentic.common_tools(inv, on_finding=on_finding, on_dismiss=on_dismiss, leads=leads)


# ------------------------------------------------------------------ helpers
def _dedupe(inv: Investigation) -> dict:
    """deduplicate_findings: одинаковые находки (тот же набор зацепок) объединяются, лишние снимаются."""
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


def _describe(s: dict) -> str:
    d = s["details"]
    t = s["type"]
    if t == "bruteforce_success":
        return (f"С адреса {d['ip']} зафиксировано {d['failures']} неудачных попыток входа по SSH (перебор логинов: {', '.join(d['users_tried'][:8])}), "
                f"после чего в {d['success_at']} выполнен успешный вход под учётной записью «{d['user']}» ({d['success_ref']}).")
    if t == "webshell":
        return (f"С адреса {d['ip']} загружен и использован файл {', '.join(d['paths'])}; через параметр cmd выполнены команды: "
                f"{'; '.join(d['commands'][:8]) or 'н/д'}.")
    if t == "beacon":
        return (f"Узел {d['src']} устанавливает соединения с {d['dst']}:{d['port']} каждые ≈{d['period_s']} с "
                f"(коэффициент вариации {d['cv']}, ср. объём {d['avg_bytes']} байт) — характерно для маячка C2.")
    if t == "large_outbound":
        return f"Передано {d['bytes'] / 1e9:.2f} ГБ с {d['src']} на {d['dst']}:{d['dst_port']} ({'внешний' if d['dst_class'] == 'external' else 'внутренний'} адрес)."
    if t.startswith("cmd_"):
        return "Команды: " + " | ".join(c[:140] for c in d.get("commands", [])[:6])
    if t == "cron_tmp_exec":
        return f"cron выполняет «{d['command']}» ({d['runs']} запусков, период ≈{d['period_s']} с)."
    if t in ("web_scan", "sqli", "traversal"):
        return f"IP {d['ip']}, запросов: {d.get('requests', d.get('count'))}, User-Agent: {', '.join(d.get('ua', [])[:2])}."
    if t == "ssh_probe":
        return f"{d['count']} соединений без аутентификации, средний интервал {d['mean_gap_s']} с, σ={d['gap_stdev_s']} с."
    if t in ("fail_then_success", "few_failures", "bruteforce"):
        return f"IP {d['ip']}, неудачных попыток: {d['failures']}" + (f", пользователь {d.get('user')}" if d.get("user") else "") + "."
    if t == "new_user":
        return f"Учётная запись {d.get('user')} UID={d.get('uid')}."
    if t == "priv_esc":
        return f"Пользователь {d.get('user')} выполнил «{d.get('cmd')}» от имени root."
    return s["title"]


def _guess_host_ip(records) -> str | None:
    """Самый частый внутренний src_ip в netflow — вероятно, исследуемый узел."""
    c = Counter(str({k.lower(): v for k, v in r.fields.items()}.get("src_ip")) for r in records if r.kind == "netflow")
    return c.most_common(1)[0][0] if c else None


def _guess_host(records) -> str:
    hosts = Counter(r.fields.get("host") for r in records if r.fields.get("host"))
    return hosts.most_common(1)[0][0] if hosts else "host"


def _timeline(inv: Investigation, records) -> list[dict]:
    by_ref = {r.ref: r for r in records}
    events = {}
    sig_by_fid = inv.ctx.get("sig_by_fid", {})
    for f in inv.findings.values():
        s = sig_by_fid.get(f.id)
        if s:
            refs = s["refs"]
            pick = refs[:3] + refs[-3:] if len(refs) > 6 else list(refs)
            if s["details"].get("success_ref"):
                pick.append(s["details"]["success_ref"])
        else:  # находка ИИ без зацепки: берём ссылки на записи из artifacts
            pick = [a for a in f.artifacts if a in by_ref][:6]
        for ref in pick:
            r = by_ref.get(ref)
            if not r:
                continue
            if ref in events and SEV_RISK[events[ref]["severity"]] >= SEV_RISK[f.severity] and events[ref]["status"] != "rejected":
                continue
            events[ref] = {"ts": r.iso(), "source": ref, "kind": r.kind, "text": r.raw[:260], "finding_id": f.id,
                           "finding": f.title, "severity": f.severity, "status": f.status, "category": f.category, "origin": f.origin}
    return sorted(events.values(), key=lambda e: e["ts"])[:250]


RE_KEY = re.compile(r"(ssh-(?:ed25519|rsa)|ecdsa-sha2-nistp256) ([A-Za-z0-9+/=]{20,})")


def _iocs(inv: Investigation, records) -> list[dict]:
    out: dict[str, dict] = {}
    for f in inv.active_findings():
        if SEV_RISK[f.severity] < 2:
            continue
        for e in f.entities:
            typ, _, val = e.partition(":")
            if not val or (typ == "ip" and detectors.ip_class(val) == "internal"):
                continue
            item = out.setdefault(e, {"type": {"ip": "IPv4", "url": "URL", "file": "Путь к файлу", "user": "Учётная запись"}.get(typ, typ),
                                      "value": val, "findings": [], "severity": f.severity})
            if f.id not in item["findings"]:
                item["findings"].append(f.id)
            if SEV_RISK[f.severity] > SEV_RISK[item["severity"]]:
                item["severity"] = f.severity
    for r in records:
        if r.kind == "shell" and (m := RE_KEY.search(r.raw)):
            try:
                fp = base64.b64encode(hashlib.sha256(base64.b64decode(m.group(2) + "==")).digest()).decode().rstrip("=")
            except Exception:  # noqa: BLE001
                fp = hashlib.sha256(m.group(2).encode()).hexdigest()[:43]
            out[f"key:{fp}"] = {"type": "SSH-ключ (SHA256)", "value": f"SHA256:{fp}", "findings": [], "severity": "critical", "source": r.ref}
    return sorted(out.values(), key=lambda x: (-SEV_RISK[x["severity"]], x["type"], x["value"]))
