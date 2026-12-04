"""Чат следователя с делом: ИИ отвечает на вопросы, сам вызывая инструменты над уликами дела.

Ответ обязан ссылаться на находки (F-xx) и вызовы инструментов (TC-xxx); все вызовы пишутся в audit-лог дела.
Если дело выполнено в текущем запуске сервера — доступны инструменты над сырыми уликами (поиск по логам,
профили адресов, история через API). Иначе — только над сохранённым снимком дела.
"""
from __future__ import annotations

import threading
from typing import Any

from .. import db
from .agentic import AgentTool, run_agent
from .engine import Investigation

_locks: dict[str, threading.Lock] = {}

SYSTEM = (
    "Ты — ИИ-ассистент следователя по уже проведённому расследованию. Отвечай на вопрос следователя по-русски, "
    "кратко и по существу. Используй инструменты, чтобы найти факты в материалах дела; не выдумывай. В ответе "
    "обязательно ссылайся на находки (F-xx) и/или вызовы инструментов (TC-xxx), на которых основан ответ. "
    "Если данных нет — так и скажи и предложи, какой запрос/экспертиза нужны. Когда ответ готов — вызови finish, "
    "положив полный ответ в summary."
)


def _snapshot_tools(snap: dict) -> list[AgentTool]:
    findings = {f["id"]: f for f in snap.get("findings", []) + snap.get("rejected", [])}

    def list_findings(a: dict) -> dict:
        return {"findings": [{"id": f["id"], "title": f["title"], "severity": f["severity"], "status": f["status"],
                              "first_seen": f.get("first_seen"), "origin": f.get("origin")} for f in findings.values()]}

    def get_finding(a: dict) -> dict:
        f = findings.get(a.get("finding_id"))
        if not f:
            raise KeyError(f"нет находки {a.get('finding_id')}")
        return {k: f.get(k) for k in ("id", "title", "description", "severity", "confidence", "status", "evidence_refs",
                                       "entities", "mitre", "artifacts", "first_seen", "last_seen", "critique", "origin")}

    def case_summary(a: dict) -> dict:
        out: dict[str, Any] = {"title": snap.get("title"), "mode": snap.get("mode"),
                               "hypotheses": [{"id": h["id"], "q": h["question"], "status": h["status"], "reason": h["reason"]}
                                              for h in snap.get("hypotheses", [])]}
        if snap.get("mode") == "forensics":
            out["timeline"] = [{"ts": e["ts"], "text": e["text"][:160], "finding": e["finding_id"], "status": e["status"]}
                               for e in snap.get("timeline", []) if e.get("status") != "rejected"][:40]
            out["iocs"] = snap.get("iocs", [])[:25]
        else:
            out["taint"] = snap.get("taint")
            out["paths"] = (snap.get("paths") or [])[:5]
            out["behavior"] = snap.get("behavior")
            out["requests"] = [r.get("title") for r in snap.get("requests", [])]
        return out

    return [
        AgentTool("case_summary", "Сводка дела: вопросы следствия и их решения, хронология/IoC или taint/цепочки/поведение.", {}, [],
                  case_summary, summarize=lambda r: "сводка дела"),
        AgentTool("list_findings", "Все находки дела (включая снятые самопроверкой).", {}, [], list_findings,
                  summarize=lambda r: f"находок: {len(r['findings'])}"),
        AgentTool("get_finding", "Полная карточка находки: описание, доказательства TC-xxx, критика.", {"finding_id": {"type": "string"}},
                  ["finding_id"], get_finding, summarize=lambda r: f"{r['id']}: {r['title'][:50]}"),
    ]


def ask(case_id: str, live_inv: Investigation | None, question: str) -> dict:
    lock = _locks.setdefault(case_id, threading.Lock())
    with lock:
        if live_inv is not None and live_inv.ctx.get("pipeline") is not None:
            inv = live_inv
            snap = inv.snapshot()
            pipe = inv.ctx["pipeline"]
            tools = [t for t in pipe._tools(inv, "correlation") if t.kind == "evidence"]
            mode = "полный доступ к уликам"
        else:
            c = db.get_case(case_id)
            if not c or not c.get("result"):
                raise KeyError("дело не найдено")
            snap = c["result"]
            inv = Investigation(f"{case_id}-chat", c["mode"], c["title"], {"use_llm": True})
            tools = []
            mode = "по сохранённому снимку дела"
        tools = _snapshot_tools(snap) + tools + [
            AgentTool("finish", "Дать окончательный ответ следователю (в summary).", {"summary": {"type": "string"}}, ["summary"],
                      lambda a: {"ok": True}, kind="control")]
        prev_phase = inv.current_phase
        inv.current_phase = "chat"
        first = len(inv.events)
        try:
            inv.emit("chat_question", f"Вопрос следователя: {question}", {"question": question})
            res = run_agent(inv, "ИИ-ассистент", SYSTEM, f"Вопрос следователя: {question}", tools, max_steps=6)
        finally:
            inv.current_phase = prev_phase
        answer = res.summary or ("Модель недоступна: " + res.reason if not res.ok else "Ответ не сформирован.")
        inv.emit("chat_answer", answer[:4000], {"question": question}, phase="chat")
        if inv is live_inv:
            try:
                db.finish_case(inv.case_id, inv.status, inv.snapshot())
            except Exception:  # noqa: BLE001
                pass
        trace = [e for e in inv.events[first:] if e["type"] in ("agent_action", "agent_thought", "tool_result", "tool_error")]
        return {"answer": answer, "ok": res.ok, "mode": mode, "steps": res.steps, "trace": trace,
                "audit": [inv.audit[k] for k in list(inv.audit)[-20:]]}
