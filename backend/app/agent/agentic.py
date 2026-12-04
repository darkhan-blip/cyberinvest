"""Агентный цикл (tool calling), как сессии planner / executor / analyst в Mulder.

Модель сама решает, какие инструменты вызвать и с какими параметрами, видит результат и идёт по следу.
Ограничения, которые не может обойти модель:
  * каждый вызов пишется в append-only audit-лог (TC-xxx, хэш вывода, длительность);
  * находка принимается только со ссылками на успешные вызовы инструментов-улик (provenance gate);
  * вопрос следствия закрывается как answered только с подтверждающими находками, ruled_out — только с
    проверкой улик (ссылка на поиск/инструмент) или снятыми находками (правило Mulder);
  * бюджет шагов ограничен; при сбое модели расследование продолжается на детерминированных правилах.
"""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Callable

from ..config import settings
from .engine import SEVERITY_ORDER, Investigation
from .llm_providers import Conversation, LLMError, ToolCall, ToolSpec, Turn, emit_llm_calls, get_provider

RATIONALE = {"type": "string", "description": "Одной фразой по-русски: зачем этот вызов (видно следователю как ход мысли агента)"}

AGENT_RULES = (
    "\n\nПРАВИЛА РАБОТЫ (обязательны):\n"
    "1. Факты — только из результатов инструментов. Не придумывай IP, кошельки, даты, суммы, хэши.\n"
    "2. Каждый результат инструмента-улики имеет tool_call_id (TC-xxx). В submit_finding.evidence_refs указывай "
    "только TC-xxx инструментов, которые реально показали эти факты. Находки без ссылок отклоняются сервером.\n"
    "3. Вызывай независимые инструменты параллельно в одном ходе — это экономит время.\n"
    "4. Будь скептичен: массовые обращения могут быть роботами/сканерами/мониторингом, крупные передачи — бэкапом, "
    "переводы — от бирж. Если зацепка оказалась шумом, вызови dismiss_lead с аргументом.\n"
    "5. Пиши по-русски, коротко, деловым стилем. Когда работа фазы выполнена — вызови finish."
)


@dataclass
class AgentTool:
    name: str
    description: str
    properties: dict
    required: list[str]
    fn: Callable[[dict], Any]
    kind: str = "evidence"  # evidence | meta | control
    summarize: Callable[[Any], str] | None = None

    def spec(self) -> ToolSpec:
        props = {**self.properties, "rationale": RATIONALE}
        return ToolSpec(self.name, self.description,
                        {"type": "object", "properties": props, "required": self.required + ["rationale"]})


@dataclass
class AgentResult:
    ok: bool
    reason: str = ""
    steps: int = 0
    finished: bool = False
    summary: str = ""
    calls: list[dict] = field(default_factory=list)


def available(inv: Investigation | None = None) -> bool:
    if inv is not None and not inv.inputs.get("use_llm", True):
        return False
    return get_provider() is not None


def _truncate(obj: Any, limit: int = 7000) -> Any:
    """Ограничение размера вывода для модели: длинные списки укорачиваются с пометкой, а не обрезаются посреди JSON."""
    raw = json.dumps(obj, ensure_ascii=False, default=str)
    if len(raw) <= limit:
        return json.loads(raw)
    if isinstance(obj, dict):
        out = dict(obj)
        for _ in range(8):
            lists = [k for k, v in out.items() if isinstance(v, list) and len(v) > 2]
            if not lists:
                break
            k = max(lists, key=lambda k: len(json.dumps(out[k], ensure_ascii=False, default=str)))
            full = len(obj[k]) if isinstance(obj.get(k), list) else len(out[k])
            out[k] = out[k][: max(2, len(out[k]) // 2)]
            out[f"{k}_truncated"] = f"показано {len(out[k])} из {full}; сузьте запрос"
            if len(json.dumps(out, ensure_ascii=False, default=str)) <= limit:
                return json.loads(json.dumps(out, ensure_ascii=False, default=str))
    return {"truncated_json": raw[:limit], "note": "вывод обрезан; сузьте запрос"}


def _brief(args: dict) -> dict:
    """Короткое представление аргументов для ленты (длинные тексты обрезаются)."""
    out = {}
    for k, v in args.items():
        if isinstance(v, str):
            out[k] = v if len(v) <= 90 else v[:90] + "…"
        elif isinstance(v, list):
            out[k] = [x if not isinstance(x, str) or len(x) <= 40 else x[:40] + "…" for x in v[:6]] + (["…"] if len(v) > 6 else [])
        else:
            out[k] = v
    return out


@dataclass
class AgentSpec:
    role: str
    system: str
    task: str
    tools: list[AgentTool]
    max_steps: int | None = None


class _Session:
    """Одна сессия агента. Сеть (обращение к модели) — request(), выполняется в рабочем потоке;
    исполнение инструментов и запись в audit — handle(), строго в главном потоке и в фиксированном порядке
    сессий. Поэтому номера TC-xxx и F-xx детерминированы и кэш ответов воспроизводит параллельный прогон."""

    def __init__(self, inv: Investigation, prov, spec: AgentSpec):
        self.inv, self.role = inv, spec.role
        self.max_steps = spec.max_steps or settings.agent_max_steps
        self.by_name = {t.name: t for t in spec.tools}
        self.conv = Conversation(prov, spec.system + AGENT_RULES, [t.spec() for t in spec.tools],
                                 use_cache=not inv.inputs.get("live_llm"))
        self._rec = 0  # сколько записей «чёрного ящика» уже опубликовано
        self.res = AgentResult(ok=True)
        self.pending: dict = {"user_text": spec.task}
        self.done = False
        self.nudges = 0
        self.t0 = time.time()
        inv.emit("agent_start", f"{spec.role}: сессия начата ({prov.label}, бюджет {self.max_steps} шагов)",
                 {"role": spec.role, "provider": prov.label, "tools": [t.name for t in spec.tools]})

    def request(self):
        try:
            return self.conv.send(**self.pending), None
        except Exception as e:  # noqa: BLE001 — разбирается в handle()
            return None, e

    def fail(self, e: Exception) -> None:
        self.res.ok, self.done = False, True
        if isinstance(e, LLMError):
            self.res.reason = str(e)
            self.inv.emit("llm", f"{self.role}: модель недоступна ({e}) — продолжаем на детерминированных правилах", level="warning")
        else:
            self.res.reason = f"{type(e).__name__}: {e}"
            self.inv.emit("llm", f"{self.role}: сбой агентного цикла ({self.res.reason}) — фолбэк на правила", level="warning")

    def handle(self, turn: Turn | None, err: Exception | None) -> None:
        self._rec = emit_llm_calls(self.inv, self.role, self.conv, self._rec)  # главный поток: порядок событий детерминирован
        if err is not None:
            return self.fail(err)
        try:
            self._handle(turn)
        except Exception as e:  # noqa: BLE001 — ИИ-слой никогда не роняет расследование
            self.fail(e)

    def _handle(self, turn: Turn) -> None:
        inv, role, res = self.inv, self.role, self.res
        res.steps += 1
        step = res.steps
        inv.llm_stats["agent_steps"] += 1
        if turn.model and turn.model not in inv.llm_stats["models"]:
            inv.llm_stats["models"].append(turn.model)
        if turn.text.strip():
            inv.emit("agent_thought", turn.text.strip()[:1500], {"role": role, "step": step, "cached": turn.cached})
        if not turn.calls:
            if not turn.text.strip() and self.nudges < 1 and step < self.max_steps:
                self.nudges += 1  # пустой ответ модели (бывает у бесплатных моделей) — один раз подталкиваем
                self.pending = {"user_text": "Продолжай: вызови нужные инструменты (submit_finding / dismiss_lead / "
                                             "resolve_question) или finish, если работа фазы выполнена."}
                return
            res.finished, res.summary, self.done = True, turn.text.strip(), True
            return
        results: list[tuple[ToolCall, dict]] = []
        stop = False
        for call in turn.calls[:8]:
            args = dict(call.args or {})
            why = str(args.pop("rationale", "") or "").strip()
            tool = self.by_name.get(call.name)
            inv.emit("agent_action", f"{role} → {call.name}" + (f": {why}" if why else ""),
                     {"role": role, "tool": call.name, "args": _brief(args), "rationale": why, "step": step,
                      "cached": turn.cached})
            res.calls.append({"tool": call.name, "args": args, "rationale": why})
            if not tool:
                results.append((call, {"ok": False, "error": f"неизвестный инструмент {call.name}"}))
                continue
            if tool.kind == "control":  # finish
                res.finished, res.summary, stop = True, str(args.get("summary", "")), True
                if res.summary:
                    inv.emit("agent_thought", res.summary[:1500], {"role": role, "step": step, "final": True})
                results.append((call, {"ok": True}))
                continue
            out = inv.tool(call.name, lambda a=args, t=tool: t.fn(a), summarize=tool.summarize,
                           _kind=tool.kind, _by="agent", _log_params=args)
            tc = inv.last_tool_call
            if out is None:
                err = inv.audit.get(tc, {}).get("error", "ошибка инструмента")
                results.append((call, {"ok": False, "tool_call_id": tc, "error": err}))
            else:
                payload = {"ok": True, "result": _truncate(out)}
                if tool.kind == "evidence":
                    payload["tool_call_id"] = tc
                results.append((call, payload))
        if stop:
            self.done = True
            return
        if step >= self.max_steps:
            inv.emit("agent_thought", f"{role}: бюджет шагов исчерпан — фаза завершается, незакрытое проверит аудит покрытия",
                     {"role": role, "budget": True}, level="warning")
            self.done = True
            return
        remaining = self.max_steps - step
        if remaining <= 2:
            results[-1][1]["system_note"] = f"Осталось шагов: {remaining}. Сдай находки и вызови finish."
        self.pending = {"tool_results": results}

    def close(self) -> AgentResult:
        inv, conv, res = self.inv, self.conv, self.res
        inv.llm_stats["calls"] += conv.calls
        inv.llm_stats["cached"] += conv.cached_calls
        inv.llm_stats["tokens_in"] += conv.tokens_in
        inv.llm_stats["tokens_out"] += conv.tokens_out
        inv.llm_stats["sessions"].append({"role": self.role, "phase": inv.current_phase, "steps": res.steps, "ok": res.ok,
                                          "llm_calls": conv.calls, "cached": conv.cached_calls,
                                          "duration_s": round(time.time() - self.t0, 1)})
        if conv.calls:
            inv.llm_used = True
        inv.emit("agent_end", f"{self.role}: сессия завершена — шагов {res.steps}, обращений к модели {conv.calls}"
                 + (f" (из кэша {conv.cached_calls})" if conv.cached_calls else ""), {"role": self.role, "ok": res.ok})
        return res


def run_agents(inv: Investigation, specs: list[AgentSpec]) -> list[AgentResult]:
    """Несколько агентов параллельно (как параллельная экстракция по источникам в Mulder).

    Ходы идут «раундами»: все активные сессии одновременно обращаются к модели (каждая — через свой ключ
    из пула), затем их вызовы инструментов исполняются по очереди. Время фазы ≈ самая длинная сессия,
    а не сумма сессий."""
    prov = get_provider()
    if prov is None or not inv.inputs.get("use_llm", True):
        return [AgentResult(ok=False, reason="ИИ недоступен") for _ in specs]
    inv.llm_stats["provider"] = prov.label
    if len(specs) > 1:
        inv.emit("agent_start", f"Параллельная работа {len(specs)} ИИ-агентов: " + "; ".join(s.role for s in specs),
                 {"role": "оркестратор", "parallel": len(specs)})
    sessions = [_Session(inv, prov, sp) for sp in specs]
    pool = ThreadPoolExecutor(max_workers=len(sessions)) if len(sessions) > 1 else None
    try:
        while active := [s for s in sessions if not s.done]:
            if pool:
                futures = [pool.submit(s.request) for s in active]
                outcomes = [f.result() for f in futures]
            else:
                outcomes = [active[0].request()]
            if any(t is not None and t.cached for t, _ in outcomes):
                inv.pause(1.5)  # воспроизведение из кэша — даём жюри увидеть ход рассуждений
            for s, (turn, err) in zip(active, outcomes):
                s.handle(turn, err)
    finally:
        if pool:
            pool.shutdown(wait=False)
    return [s.close() for s in sessions]


def run_agent(inv: Investigation, role: str, system: str, task: str, tools: list[AgentTool],
              max_steps: int | None = None) -> AgentResult:
    """Одна сессия агента. role — имя роли в ленте (например «ИИ-аналитик»)."""
    return run_agents(inv, [AgentSpec(role, system, task, tools, max_steps)])[0]


# ============================================================ общие инструменты
def common_tools(inv: Investigation, *, on_finding: Callable | None = None, on_dismiss: Callable | None = None,
                 leads: dict[str, dict] | None = None, allow_findings: bool = True) -> list[AgentTool]:
    """submit_finding / dismiss_lead / resolve_question / list_questions / finish — как в Mulder."""
    leads = leads if leads is not None else {}

    def submit_finding(a: dict) -> dict:
        refs = [str(r) for r in a.get("evidence_refs") or []]
        lead_ids = [l for l in a.get("lead_ids") or [] if l in leads]
        for lid in lead_ids:  # инструмент-экстрактор, который нашёл зацепку, — тоже доказательство
            refs += leads[lid].get("tc", [])
        bad = inv.bad_refs(refs)
        if bad:
            refs = [r for r in refs if r not in bad]
        sev = a.get("severity", "medium")
        sev = sev if sev in SEVERITY_ORDER else "medium"
        f = inv.add_finding(title=str(a.get("title", ""))[:200], description=str(a.get("description", ""))[:1500],
                            severity=sev, confidence=float(a.get("confidence", 0.7) or 0.7),
                            category=str(a.get("category") or "ИИ-анализ"), evidence_refs=refs,
                            entities=[str(e) for e in a.get("entities") or []][:20], mitre=[str(m) for m in a.get("mitre") or []][:6],
                            artifacts=[str(x) for x in a.get("artifacts") or []][:10],
                            first_seen=a.get("first_seen"), last_seen=a.get("last_seen"), origin="agent", lead_ids=lead_ids)
        if not f:
            return {"accepted": False, "error": "provenance gate: нет ни одной валидной ссылки на инструмент-улику "
                                                f"(недопустимые: {bad}). Сначала получи факты инструментом и сошлись на его TC-xxx."}
        for q in a.get("question_ids") or []:
            h = inv.hypotheses.get(q)
            if h and f.id not in h.finding_ids:
                h.finding_ids.append(f.id)
        if on_finding:
            on_finding(f, a)
        return {"accepted": True, "finding_id": f.id, "dropped_refs": bad}

    def dismiss_lead(a: dict) -> dict:
        lid = a.get("lead_id")
        if lid not in leads:
            return {"ok": False, "error": f"нет зацепки {lid}"}
        if on_dismiss:
            return on_dismiss(lid, str(a.get("reason", "")), [str(r) for r in a.get("evidence_refs") or []])
        return {"ok": True}

    def resolve_question(a: dict) -> dict:
        qid, status = a.get("question_id"), a.get("status")
        h = inv.hypotheses.get(qid)
        if not h:
            return {"ok": False, "error": f"нет вопроса {qid}; доступны: {list(inv.hypotheses)}"}
        fids = [f for f in a.get("finding_ids") or [] if f in inv.findings]
        refs = [r for r in a.get("evidence_refs") or [] if not inv.bad_refs([r])]
        reason = str(a.get("reason", ""))[:600]
        if status == "answered":
            active = [f for f in fids if inv.findings[f].status != "rejected"]
            if not active:
                return {"ok": False, "error": "answered требует подтверждающих активных находок (finding_ids)"}
            inv.resolve(qid, "answered", f"[ИИ] {reason}", active)
        elif status == "ruled_out":
            if not refs and not fids:
                return {"ok": False, "error": "ruled_out требует проверки улик: укажи evidence_refs (TC-xxx поиска/инструмента) "
                                             "или finding_ids снятых находок"}
            inv.resolve(qid, "ruled_out", f"[ИИ] {reason}" + (f" (проверено: {', '.join(refs)})" if refs else ""), fids)
        elif status == "undetermined":
            inv.resolve(qid, "undetermined", f"[ИИ] {reason}", fids)
        else:
            return {"ok": False, "error": "status: answered | ruled_out | undetermined"}
        inv.hypotheses[qid].source = inv.hypotheses[qid].source
        return {"ok": True, "question": qid, "status": inv.hypotheses[qid].status}

    def list_questions(a: dict) -> dict:
        return {"questions": [{"id": h.id, "question": h.question, "status": h.status, "finding_ids": h.finding_ids}
                              for h in inv.hypotheses.values()],
                "findings": [{"id": f.id, "title": f.title, "severity": f.severity, "status": f.status, "origin": f.origin}
                             for f in inv.findings.values()]}

    tools = [
        AgentTool("list_questions", "Список вопросов следствия и уже сданных находок.", {}, [], list_questions, kind="meta"),
        AgentTool("resolve_question", "Закрыть вопрос следствия: answered (есть подтверждающие находки), ruled_out (проверено — "
                  "признаков нет / сработки оказались шумом), undetermined (данных недостаточно).",
                  {"question_id": {"type": "string"}, "status": {"type": "string", "enum": ["answered", "ruled_out", "undetermined"]},
                   "finding_ids": {"type": "array", "items": {"type": "string"}},
                   "evidence_refs": {"type": "array", "items": {"type": "string"}}, "reason": {"type": "string"}},
                  ["question_id", "status", "reason"], resolve_question, kind="meta",
                  summarize=lambda r: f"{r.get('question')} → {r.get('status')}" if r.get("ok") else f"отклонено: {r.get('error', '')[:80]}"),
        AgentTool("finish", "Завершить работу в текущей фазе (кратко подытожь, что установлено).",
                  {"summary": {"type": "string"}}, ["summary"], lambda a: {"ok": True}, kind="control"),
    ]
    if allow_findings:
        tools[:0] = [
            AgentTool("submit_finding", "Сдать подтверждённую находку. evidence_refs — TC-xxx инструментов, показавших факты; "
                      "lead_ids — зацепки экстракторов (L-xx), на которых она основана; question_ids — вопросы следствия, к которым относится.",
                      {"title": {"type": "string", "description": "Короткий заголовок с ключевыми индикаторами (IP, учётка, адрес)"},
                       "description": {"type": "string", "description": "Что произошло, когда, откуда — только факты из инструментов"},
                       "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
                       "confidence": {"type": "number"}, "category": {"type": "string"},
                       "evidence_refs": {"type": "array", "items": {"type": "string"}},
                       "lead_ids": {"type": "array", "items": {"type": "string"}},
                       "question_ids": {"type": "array", "items": {"type": "string"}},
                       "entities": {"type": "array", "items": {"type": "string"}, "description": "ip:…, user:…, file:…, url:…, addr:…"},
                       "mitre": {"type": "array", "items": {"type": "string"}},
                       "first_seen": {"type": "string"}, "last_seen": {"type": "string"}},
                      ["title", "description", "severity", "confidence", "evidence_refs"], submit_finding, kind="meta",
                      summarize=lambda r: f"принята {r['finding_id']}" if r.get("accepted") else "отклонена provenance-гейтом"),
            AgentTool("dismiss_lead", "Отклонить зацепку экстрактора как ложное срабатывание / легитимную активность — с аргументом "
                      "из данных (это попадёт в блок «отсеянные гипотезы»).",
                      {"lead_id": {"type": "string"}, "reason": {"type": "string"},
                       "evidence_refs": {"type": "array", "items": {"type": "string"}}},
                      ["lead_id", "reason"], dismiss_lead, kind="meta",
                      summarize=lambda r: "зацепка отклонена" if r.get("ok") else f"ошибка: {r.get('error', '')[:60]}"),
        ]
    return tools
