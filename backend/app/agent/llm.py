"""Структурированные LLM-вызовы фаз (планировщик, адвокат дьявола, составитель отчёта).

Работает с любым провайдером из llm_providers (Gemini бесплатно, Ollama локально, Claude). LLM не создаёт
факты: он получает только то, что уже извлекли инструменты, и возвращает JSON по жёсткой схеме. Ссылки на
несуществующие находки отбрасываются. Если модель недоступна — расследование продолжается на правилах.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from .llm_providers import Conversation, LLMError, emit_llm_calls, get_provider, parse_json

log = logging.getLogger("llm")


def available() -> bool:
    return get_provider() is not None


def provider_label() -> str | None:
    p = get_provider()
    return p.label if p else None


SYSTEM_BASE = (
    "Ты — аналитик подразделения по борьбе с киберпреступностью. Работаешь только с фактами, "
    "которые переданы во входных данных (результаты инструментов с идентификаторами TC-xxx и находки F-xx). "
    "Не придумывай IP-адреса, кошельки, хэши, даты и суммы. Если данных недостаточно — так и скажи. "
    "Пиши по-русски, кратко, в деловом стиле служебной справки. Ссылайся на идентификаторы находок (F-xx)."
)


def structured(task: str, payload: dict, schema: dict, max_tokens: int = 4000, inv=None,
               thinking: str | None = None, role: str = "ИИ") -> tuple[dict | None, str]:
    """Возвращает (json | None, комментарий для лога)."""
    prov = get_provider()
    if prov is None:
        return None, "ИИ не настроен (нет GEMINI_API_KEY / Ollama / ANTHROPIC_API_KEY) — детерминированный режим"
    content = f"{task}\n\nВходные данные (JSON):\n{json.dumps(payload, ensure_ascii=False, default=str)[:60000]}"
    live = bool(inv is not None and inv.inputs.get("live_llm"))
    conv = Conversation(prov, SYSTEM_BASE, thinking=thinking, use_cache=not live)
    try:
        turn = conv.send(user_text=content, schema=schema)
        data = parse_json(turn.text)
        if not isinstance(data, dict):
            raise ValueError("ожидался JSON-объект")
        missing = [k for k in schema.get("required", []) if k not in data]
        if missing:
            raise ValueError(f"нет полей {missing}")
        note = f"{turn.model}" + (" (ответ из кэша)" if turn.cached else f", токены: in={turn.tokens_in} out={turn.tokens_out}")
        return data, note
    except LLMError as e:
        return None, f"модель недоступна ({e}) — фолбэк на правила"
    except (json.JSONDecodeError, ValueError) as e:
        return None, f"некорректный JSON от модели ({e}) — фолбэк на правила"
    except Exception as e:  # noqa: BLE001 — ИИ-слой никогда не должен ронять расследование
        log.exception("LLM call failed")
        return None, f"непредвиденная ошибка LLM ({type(e).__name__}) — фолбэк на правила"
    finally:
        if inv is not None:
            emit_llm_calls(inv, role, conv)
            st = inv.llm_stats
            st["provider"] = prov.label
            st["calls"] += conv.calls
            st["cached"] += conv.cached_calls
            st["tokens_in"] += conv.tokens_in
            st["tokens_out"] += conv.tokens_out


# ------------------------------------------------------------------ schemas
PLAN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "input_assessment": {"type": "string"},
        "extra_hypotheses": {"type": "array", "items": {"type": "string"}},
        "priorities": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["input_assessment", "extra_hypotheses", "priorities"],
    "additionalProperties": False,
}

CRITIQUE_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "verdicts": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "finding_id": {"type": "string"},
                    "verdict": {"type": "string", "enum": ["keep", "downgrade", "reject"]},
                    "new_severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info", "unchanged"]},
                    "reason": {"type": "string"},
                },
                "required": ["finding_id", "verdict", "new_severity", "reason"],
                "additionalProperties": False,
            },
        },
        "alternative_explanations": {"type": "array", "items": {"type": "string"}},
        "alternative_narrative": {"type": "string"},
    },
    "required": ["verdicts", "alternative_explanations", "alternative_narrative"],
    "additionalProperties": False,
}

REPORT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "executive_summary": {"type": "string"},
        "key_conclusions": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "text": {"type": "string"},
                    "finding_ids": {"type": "array", "items": {"type": "string"}},
                },
                "required": ["text", "finding_ids"],
                "additionalProperties": False,
            },
        },
        "investigative_versions": {"type": "array", "items": {"type": "string"}},
        "next_steps": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["executive_summary", "key_conclusions", "investigative_versions", "next_steps"],
    "additionalProperties": False,
}


def findings_payload(inv) -> list[dict]:
    out = []
    for f in inv.findings.values():
        out.append({
            "id": f.id, "title": f.title, "description": f.description, "severity": f.severity,
            "confidence": f.confidence, "status": f.status, "category": f.category, "origin": f.origin,
            "evidence_refs": f.evidence_refs, "artifacts": f.artifacts[:5],
            "rule_critique": [c["reason"] for c in f.critique],
        })
    return out


def _skip(inv, role: str) -> bool:
    if not inv.inputs.get("use_llm", True):
        inv.emit("llm", f"{role}: ИИ-слой выключен пользователем — детерминированный режим", level="info")
        return True
    return False


def llm_plan(inv, input_summary: dict) -> None:
    if _skip(inv, "ИИ-планировщик"):
        return
    data, note = structured(
        "Фаза КАТАЛОГИЗАЦИЯ (ты — планировщик расследования). По каталогу улик оцени, какие системы и типы данных "
        "представлены и что в них видно уже по превью. Предложи до 3 дополнительных проверяемых вопросов следствия, "
        "специфичных для ЭТИХ данных (их нет в existing_hypotheses), и приоритеты проверки (какие источники и "
        "индикаторы смотреть первыми и почему).",
        input_summary, PLAN_SCHEMA, max_tokens=2500, inv=inv, thinking="minimal", role="ИИ-планировщик",
    )
    inv.emit("llm", f"ИИ-планировщик: {note}", level="info" if data else "warning")
    if not data:
        return
    inv.llm_used = True
    inv.llm_notes.append("plan")
    inv.emit("agent_thought", data["input_assessment"][:1500], {"role": "ИИ-планировщик"})
    for i, q in enumerate(data["extra_hypotheses"][:3], 1):
        inv.add_hypothesis(f"H-AI{i}", q, source="llm")
    if data["priorities"]:
        inv.emit("agent_thought", "Приоритеты: " + "; ".join(data["priorities"][:5]), {"role": "ИИ-планировщик"})


def llm_critique(inv, context: dict) -> None:
    if _skip(inv, "ИИ «адвокат дьявола»"):
        return
    payload = {"findings": findings_payload(inv), "context": context}
    data, note = structured(
        "Фаза АЛЬТЕРНАТИВНАЯ ВЕРСИЯ (ты — адвокат дьявола, независимый от аналитика). Попробуй опровергнуть "
        "каждую находку: keep / downgrade / reject. Ищи ложные срабатывания: системный шум, легитимные сервисы, "
        "мониторинг, публичные биржи/пулы, совпадения без причинной связи. Отклоняй только при наличии аргумента "
        "в данных. Сформулируй альтернативную (невиновную) версию событий одним абзацем — и чем она опровергается "
        "или не опровергается. Перечисли альтернативные объяснения, которые следователь должен держать в уме.",
        payload, CRITIQUE_SCHEMA, max_tokens=4000, inv=inv, role="Адвокат дьявола",
    )
    inv.emit("llm", f"ИИ «адвокат дьявола»: {note}", level="info" if data else "warning")
    if not data:
        return
    inv.llm_used = True
    inv.llm_notes.append("critique")
    for v in data["verdicts"]:
        fid = v["finding_id"]
        if fid not in inv.findings:
            inv.emit("provenance_rejected", f"LLM сослался на несуществующую находку {fid} — проигнорировано", level="warning")
            continue
        f = inv.findings[fid]
        if v["verdict"] == "keep":
            continue
        if v["verdict"] == "reject" and f.severity in ("critical",) and f.confidence >= 0.9:
            # Сильные находки, подтверждённые несколькими инструментами, LLM может только понизить
            inv.critique_finding(fid, "downgrade", f"[ИИ] {v['reason']} (снятие критической находки запрещено — только понижение)",
                                 by="llm", new_confidence=max(0.5, f.confidence - 0.2))
            continue
        sev = None if v["new_severity"] == "unchanged" else v["new_severity"]
        inv.critique_finding(fid, v["verdict"], f"[ИИ] {v['reason']}", by="llm", new_severity=sev,
                             new_confidence=(0.15 if v["verdict"] == "reject" else max(0.3, f.confidence - 0.15)))
    inv.result["alternative_explanations"] = data["alternative_explanations"][:6]
    if data.get("alternative_narrative"):
        inv.result["alternative_narrative"] = data["alternative_narrative"][:2000]
        inv.emit("agent_thought", "Альтернативная версия: " + data["alternative_narrative"][:1200], {"role": "Адвокат дьявола"})


def llm_report(inv, context: dict) -> dict | None:
    if _skip(inv, "ИИ-составитель отчёта"):
        return None
    payload = {
        "findings": [x for x in findings_payload(inv) if x["status"] != "rejected"],
        "rejected": [x for x in findings_payload(inv) if x["status"] == "rejected"],
        "hypotheses": [{"id": h.id, "q": h.question, "status": h.status, "reason": h.reason} for h in inv.hypotheses.values()],
        "context": context,
    }
    data, note = structured(
        "Фаза ОТЧЁТ. Составь аналитическую справку: резюме (3–5 предложений), ключевые выводы со ссылками на "
        "finding_ids, следственные версии и конкретные следующие шаги (запросы, выемки, экспертизы).",
        payload, REPORT_SCHEMA, max_tokens=5000, inv=inv, thinking="minimal", role="ИИ-составитель отчёта",
    )
    inv.emit("llm", f"ИИ-составитель отчёта: {note}", level="info" if data else "warning")
    if not data:
        return None
    inv.llm_used = True
    inv.llm_notes.append("report")
    # привязка к фактам: выбрасываем выводы без валидных ссылок
    valid = {f.id for f in inv.active_findings()}
    kept = []
    for c in data["key_conclusions"]:
        refs = [r for r in c["finding_ids"] if r in valid]
        if refs:
            kept.append({"text": c["text"], "finding_ids": refs})
        else:
            inv.emit("provenance_rejected", f"Вывод ИИ без привязки к находкам отброшен: «{c['text'][:80]}…»", level="warning")
    data["key_conclusions"] = kept
    return data
