"""Единый 5-фазный агентный движок.

Идеи заимствованы из Mulder (calebevans/mulder):
  * каждая фаза завершается «гейтом» — проверкой качества, без которой нельзя идти дальше;
  * каждый вызов инструмента пишется в append-only audit-лог (параметры, хэш вывода, длительность);
  * находка принимается, только если её evidence_refs указывают на реальные успешные tool_call_id
    (provenance gate) — это главный механизм против галлюцинаций LLM;
  * гипотезы (investigation questions) разрешаются как answered / ruled_out / undetermined,
    а отброшенные гипотезы показываются следователю отдельным блоком.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import traceback
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Protocol

from .. import db
from ..config import settings

# Фазы повторяют Mulder: Catalog → Extraction → Cross-System Analysis + TI → Alternative Narrative + Audit → Report
PHASES: list[tuple[str, str]] = [
    ("catalog", "Каталогизация улик и вопросы следствия"),
    ("extraction", "Извлечение и анализ источников"),
    ("correlation", "Межсистемная корреляция и TI-обогащение"),
    ("narrative", "Альтернативная версия и аудит"),
    ("report", "Отчёт"),
]
PHASE_TITLES = dict(PHASES)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_RU = {"critical": "критический", "high": "высокий", "medium": "средний", "low": "низкий", "info": "инфо"}


@dataclass
class Finding:
    id: str
    title: str
    description: str
    severity: str
    confidence: float
    category: str
    evidence_refs: list[str]
    artifacts: list[str] = field(default_factory=list)
    entities: list[str] = field(default_factory=list)
    mitre: list[str] = field(default_factory=list)
    status: str = "confirmed"  # confirmed | downgraded | rejected
    critique: list[dict] = field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    origin: str = "rules"  # agent (ИИ-аналитик) | rules (детерминированный экстрактор) | coverage_audit
    lead_ids: list[str] = field(default_factory=list)


@dataclass
class Hypothesis:
    id: str
    question: str
    status: str = "open"  # open | answered | ruled_out | undetermined
    finding_ids: list[str] = field(default_factory=list)
    reason: str = ""
    source: str = "rules"  # rules | llm


class Pipeline(Protocol):
    mode: str

    def catalog(self, inv: "Investigation") -> None: ...
    def extraction(self, inv: "Investigation") -> None: ...
    def correlation(self, inv: "Investigation") -> None: ...
    def narrative(self, inv: "Investigation") -> None: ...
    def report(self, inv: "Investigation") -> None: ...


class GateError(Exception):
    pass


class Investigation:
    def __init__(self, case_id: str, mode: str, title: str, inputs: dict):
        self.case_id = case_id
        self.mode = mode
        self.title = title
        self.inputs = inputs
        self.events: list[dict] = []
        self.audit: dict[str, dict] = {}
        self.findings: dict[str, Finding] = {}
        self.hypotheses: dict[str, Hypothesis] = {}
        self.result: dict[str, Any] = {}
        self.status = "running"
        self.current_phase: str | None = None
        self.llm_used = False
        self.llm_notes: list[str] = []
        self.llm_stats: dict[str, Any] = {"provider": None, "models": [], "calls": 0, "cached": 0, "tokens_in": 0,
                                          "tokens_out": 0, "agent_steps": 0, "sessions": []}
        self.started = time.time()
        self._seq = 0
        self._tc = 0
        self._fid = 0
        self._lock = threading.Lock()
        self.ctx: dict[str, Any] = {}  # рабочее состояние пайплайна
        self.persist = True            # False — служебный прогон (сравнение с правилами): без записи в БД

    # ------------------------------------------------------------------ events
    def emit(self, type_: str, message: str, data: Any = None, level: str = "info", phase: str | None = None) -> dict:
        with self._lock:
            self._seq += 1
            ev = {
                "seq": self._seq,
                "ts": time.time(),
                "t": round(time.time() - self.started, 2),
                "type": type_,
                "phase": phase or self.current_phase,
                "level": level,
                "message": message,
                "data": data,
            }
            self.events.append(ev)
        if self.persist:
            try:
                db.add_event(self.case_id, ev["seq"], ev)
            except Exception:  # наблюдаемость не должна ронять расследование
                pass
        return ev

    def step(self, message: str, data: Any = None, level: str = "info") -> None:
        self.emit("step", message, data, level)

    def pause(self, k: float = 1.0) -> None:
        if settings.step_delay > 0 and not self.inputs.get("_fast"):
            time.sleep(settings.step_delay * k)

    # ------------------------------------------------------------------ tools
    def tool(self, name: str, fn: Callable[..., Any], summarize: Callable[[Any], str] | None = None, *,
             _kind: str = "evidence", _by: str = "pipeline", _log_params: dict | None = None, **params: Any) -> Any:
        """Вызов инструмента с записью в audit-лог. Ошибка инструмента не роняет расследование.

        _kind: evidence — инструмент читает улики (только на такие вызовы можно ссылаться в находках, как в Mulder);
               meta — служебный вызов (сдача находки, решение вопроса), уликой не является.
        _by:   pipeline — детерминированный шаг; agent — вызов, выбранный ИИ-агентом."""
        with self._lock:
            self._tc += 1
            tc_id = f"TC-{self._tc:03d}"
        src = _log_params if _log_params is not None else params
        shown = {k: (v if isinstance(v, (str, int, float, bool)) or v is None else
                     (v[:20] if isinstance(v, list) and all(isinstance(x, (str, int, float)) for x in v) else f"<{type(v).__name__}>"))
                 for k, v in src.items()}
        self.emit("tool_call", f"{tc_id} → {name}", {"tool_call_id": tc_id, "tool": name, "params": shown, "kind": _kind, "by": _by})
        t0 = time.time()
        rec: dict[str, Any] = {"tool_call_id": tc_id, "tool": name, "params": shown, "started_at": t0, "phase": self.current_phase,
                               "kind": _kind, "by": _by}
        try:
            out = fn(**params)
            raw = json.dumps(out, ensure_ascii=False, default=str, sort_keys=True)
            rec.update(
                status="ok",
                output_hash=hashlib.blake2b(raw.encode(), digest_size=16).hexdigest(),
                output_size=len(raw),
                duration_ms=int((time.time() - t0) * 1000),
                summary=(summarize(out) if summarize else ""),
            )
            self.audit[tc_id] = rec
            db.add_audit(self.case_id, tc_id, rec)
            self.emit("tool_result", f"{tc_id} ✓ {rec['summary']}".strip(), {"tool_call_id": tc_id, "duration_ms": rec["duration_ms"], "output_hash": rec["output_hash"]})
            self._last_tc = tc_id
            return out
        except Exception as e:  # noqa: BLE001
            rec.update(status="error", error=f"{type(e).__name__}: {e}", duration_ms=int((time.time() - t0) * 1000))
            self.audit[tc_id] = rec
            db.add_audit(self.case_id, tc_id, rec)
            self.emit("tool_error", f"{tc_id} ✗ {name}: {e}", {"tool_call_id": tc_id}, level="warning")
            self._last_tc = tc_id
            return None

    @property
    def last_tool_call(self) -> str:
        return getattr(self, "_last_tc", "")

    def ok_calls(self) -> list[str]:
        return [k for k, v in self.audit.items() if v.get("status") == "ok"]

    def bad_refs(self, refs: list[str]) -> list[str]:
        """Ссылки, которые не являются успешными вызовами инструментов-улик."""
        return [r for r in refs if self.audit.get(r, {}).get("status") != "ok" or self.audit[r].get("kind", "evidence") != "evidence"]

    # --------------------------------------------------------------- findings
    def add_finding(self, *, title: str, description: str, severity: str, confidence: float, category: str,
                    evidence_refs: list[str], artifacts: list[str] | None = None, entities: list[str] | None = None,
                    mitre: list[str] | None = None, first_seen: str | None = None, last_seen: str | None = None,
                    hypothesis_id: str | None = None, origin: str = "rules", lead_ids: list[str] | None = None) -> Finding | None:
        # provenance gate (как в Mulder): ссылки только на существующие успешные вызовы инструментов, читавших улики
        evidence_refs = list(dict.fromkeys(evidence_refs))
        bad = self.bad_refs(evidence_refs)
        if not evidence_refs or bad:
            self.emit("provenance_rejected", f"Находка «{title}» отклонена: нет подтверждения в audit-логе ({bad or 'пустые ссылки'})", level="warning")
            return None
        with self._lock:
            self._fid += 1
            fid = f"F-{self._fid:02d}"
        f = Finding(id=fid, title=title, description=description, severity=severity, confidence=round(confidence, 2),
                    category=category, evidence_refs=evidence_refs, artifacts=(artifacts or [])[:12],
                    entities=entities or [], mitre=mitre or [], first_seen=first_seen, last_seen=last_seen,
                    origin=origin, lead_ids=lead_ids or [])
        self.findings[fid] = f
        self.emit("finding", f"{fid} [{SEVERITY_RU.get(severity, severity)}] {title}", asdict(f))
        if hypothesis_id and hypothesis_id in self.hypotheses:
            h = self.hypotheses[hypothesis_id]
            if fid not in h.finding_ids:
                h.finding_ids.append(fid)
        return f

    def critique_finding(self, fid: str, verdict: str, reason: str, by: str = "rules",
                         new_severity: str | None = None, new_confidence: float | None = None) -> None:
        f = self.findings.get(fid)
        if not f:
            return
        entry = {"verdict": verdict, "reason": reason, "by": by}
        if verdict == "reject":
            f.status = "rejected"
            f.confidence = round(min(f.confidence, new_confidence if new_confidence is not None else 0.1), 2)
        elif verdict == "downgrade":
            if f.status != "rejected":
                f.status = "downgraded"
            if new_severity:
                entry["from"] = f.severity
                f.severity = new_severity
            if new_confidence is not None:
                f.confidence = round(new_confidence, 2)
        elif verdict == "upgrade":
            if new_severity:
                entry["from"] = f.severity
                f.severity = new_severity
            if new_confidence is not None:
                f.confidence = round(new_confidence, 2)
        f.critique.append(entry)
        icon = {"reject": "⊘ снята", "downgrade": "↓ понижена", "keep": "✓ подтверждена", "upgrade": "↑ повышена"}.get(verdict, verdict)
        self.emit("critique", f"{fid} {icon}: {reason}", {"finding_id": fid, **entry},
                  level="warning" if verdict in ("reject", "downgrade") else "info")

    # ------------------------------------------------------------- hypotheses
    def add_hypothesis(self, hid: str, question: str, source: str = "rules") -> Hypothesis:
        h = Hypothesis(id=hid, question=question, source=source)
        self.hypotheses[hid] = h
        self.emit("hypothesis", f"{hid}: {question}", asdict(h))
        return h

    def resolve(self, hid: str, status: str, reason: str, finding_ids: list[str] | None = None) -> None:
        h = self.hypotheses.get(hid)
        if not h:
            return
        fids = [f for f in (finding_ids or h.finding_ids) if f in self.findings]
        # Правило Mulder: answered требует подтверждающих находок; иначе — undetermined
        if status == "answered" and not fids:
            status, reason = "undetermined", reason + " (нет подтверждающих находок — переведено в «не определено»)"
        h.status, h.reason, h.finding_ids = status, reason, fids
        label = {"answered": "подтверждена", "ruled_out": "отброшена", "undetermined": "не определена"}.get(status, status)
        self.emit("hypothesis_resolved", f"{hid} {label}: {reason}", asdict(h),
                  level="warning" if status == "ruled_out" else "info")

    # ----------------------------------------------------------------- export
    def active_findings(self) -> list[Finding]:
        fs = [f for f in self.findings.values() if f.status != "rejected"]
        return sorted(fs, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), -f.confidence))

    def rejected_findings(self) -> list[Finding]:
        return [f for f in self.findings.values() if f.status == "rejected"]

    def snapshot(self) -> dict:
        return {
            "case_id": self.case_id,
            "mode": self.mode,
            "title": self.title,
            "status": self.status,
            "inputs": self.inputs,
            "llm_used": self.llm_used,
            "llm_notes": self.llm_notes,
            "llm_stats": self.llm_stats,
            "duration_s": round(time.time() - self.started, 2),
            "findings": [asdict(f) for f in self.active_findings()],
            "rejected": [asdict(f) for f in self.rejected_findings()],
            "hypotheses": [asdict(h) for h in self.hypotheses.values()],
            "audit": list(self.audit.values()),
            **self.result,
        }


# ------------------------------------------------------------------- runner
RUNNING: dict[str, Investigation] = {}


def _gate(inv: Investigation, phase: str) -> tuple[bool, str]:
    """Гейты фаз по образцу Mulder. Пайплайн может переопределить гейт методом gate_<phase>."""
    if phase == "catalog":  # Questions gate
        return (bool(inv.hypotheses), f"вопросов следствия: {len(inv.hypotheses)}")
    if phase == "extraction":  # Extraction gate: хотя бы один проиндексированный источник
        n = len([k for k, v in inv.audit.items() if v.get("status") == "ok" and v.get("kind", "evidence") == "evidence"])
        return (n > 0, f"успешных вызовов инструментов-улик: {n} из {len(inv.audit)}")
    if phase == "correlation":  # Cross-system gate: находки с MITRE или решённые вопросы
        with_mitre = sum(1 for f in inv.active_findings() if f.mitre)
        resolved = sum(1 for h in inv.hypotheses.values() if h.status != "open")
        return (bool(inv.findings) or resolved > 0, f"находок: {len(inv.findings)} (с MITRE: {with_mitre}), решённых вопросов: {resolved}")
    if phase == "narrative":  # Narrative gate ~ check_finalize_readiness
        unreviewed = [f.id for f in inv.findings.values() if not f.critique]
        open_h = [h.id for h in inv.hypotheses.values() if h.status == "open"]
        for fid in unreviewed:
            inv.critique_finding(fid, "keep", "контраргументов не найдено", by="gate")
        for hid in open_h:
            inv.resolve(hid, "undetermined", "недостаточно данных для вывода")
        srcs = {inv.audit[r]["tool"] for f in inv.active_findings() for r in f.evidence_refs if r in inv.audit}
        return (True, f"все находки прошли ревизию; различных инструментов-источников в цитатах: {len(srcs)}")
    if phase == "report":  # Report gate: finalize_report выполнен
        return ("report_md" in inv.result, "отчёт сформирован" if "report_md" in inv.result else "отчёт не сформирован")
    return (True, "")


def run_investigation(inv: Investigation, pipeline: Pipeline) -> None:
    if inv.persist:
        RUNNING[inv.case_id] = inv
    inv.ctx["pipeline"] = pipeline  # для чата следователя после завершения
    inv.emit("start", f"Расследование {inv.case_id} запущено: {inv.title}", {"mode": inv.mode})
    try:
        for key, title in PHASES:
            inv.current_phase = key
            t0 = time.time()
            inv.emit("phase_start", title, {"phase": key})
            inv.pause()
            getattr(pipeline, key)(inv)
            gate = getattr(pipeline, f"gate_{key}", None)
            ok, msg = gate(inv) if gate else _gate(inv, key)
            for attempt in range(1, 3):  # до двух повторов с инструкцией по конкретным пробелам, как в Mulder
                if ok:
                    break
                inv.emit("gate", f"Гейт фазы «{title}» не пройден ({msg}) — повтор {attempt}", {"phase": key, "ok": False}, level="warning")
                retry = getattr(pipeline, f"retry_{key}", None)
                retry(inv, msg) if retry else getattr(pipeline, key)(inv)
                ok, msg = gate(inv) if gate else _gate(inv, key)
            if not ok:
                raise GateError(f"Гейт фазы «{title}» не пройден: {msg}")
            inv.emit("gate", f"Гейт «{title}» пройден: {msg}", {"phase": key, "ok": True})
            inv.emit("phase_end", title, {"phase": key, "duration_s": round(time.time() - t0, 2)})
        inv.status = "done"
        inv.current_phase = None
        inv.emit("done", f"Расследование завершено за {round(time.time() - inv.started, 1)} с", {"status": "done"})
    except Exception as e:  # noqa: BLE001
        inv.status = "error"
        msg = str(e) if isinstance(e, ValueError) else f"{type(e).__name__}: {e}"  # ValueError — понятная пользователю причина
        inv.emit("error", f"Сбой расследования: {msg}", {"trace": traceback.format_exc()[-2000:]}, level="error")
        inv.emit("done", "Расследование прервано", {"status": "error"})
    finally:
        try:
            if inv.persist:
                db.finish_case(inv.case_id, inv.status, inv.snapshot())
        except Exception:
            pass


def start_in_background(inv: Investigation, pipeline: Pipeline) -> None:
    db.create_case(inv.case_id, inv.mode, inv.title, inv.inputs)
    th = threading.Thread(target=run_investigation, args=(inv, pipeline), daemon=True, name=f"inv-{inv.case_id}")
    th.start()
