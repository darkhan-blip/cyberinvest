"""«ИИ против правил»: тот же кейс прогоняется без ИИ (детерминированные экстракторы и правила самопроверки),
и результаты сопоставляются. Жюри видит, что именно добавил ИИ-агент: решения, которых нет в правилах."""
from __future__ import annotations

import re
from typing import Any

SEV_HIGH = ("critical", "high")


def _norm(title: str) -> str:
    return re.sub(r"\s+", " ", title or "").strip().lower()


def _last_reason(f: dict, by: str | None = None) -> str:
    crit = [c for c in f.get("critique") or [] if by is None or c.get("by") == by]
    return crit[-1]["reason"] if crit else ""


def _hyp_counts(r: dict) -> dict:
    out = {"answered": 0, "ruled_out": 0, "undetermined": 0, "open": 0}
    for h in r.get("hypotheses", []):
        out[h["status"]] = out.get(h["status"], 0) + 1
    return out


def build(ai: dict, rules: dict) -> dict[str, Any]:
    af, ar = ai.get("findings", []), ai.get("rejected", [])
    rf, rr = rules.get("findings", []), rules.get("rejected", [])
    ai_all = af + ar
    llm_verdicts = [(f, c) for f in ai_all for c in f.get("critique") or [] if c.get("by") == "llm"]
    ai_h = [h for h in ai.get("hypotheses", []) if h.get("source") == "llm"]
    hc_ai, hc_r = _hyp_counts(ai), _hyp_counts(rules)
    audit_ai = ai.get("audit", [])
    st = ai.get("llm_stats") or {}

    metrics = [
        ["Подтверждённых находок", len(rf), len(af)],
        ["Из них критических и высоких", sum(f["severity"] in SEV_HIGH for f in rf), sum(f["severity"] in SEV_HIGH for f in af)],
        ["Снято как шум / ложные", len(rr), len(ar)],
        ["Находок сформулировал ИИ", 0, sum(f.get("origin") == "agent" for f in ai_all)],
        ["Вердиктов ИИ-критика («адвокат дьявола»)", 0, len(llm_verdicts)],
        ["Вопросов следствия закрыто (да / нет / не определено)",
         f"{hc_r['answered']} / {hc_r['ruled_out']} / {hc_r['undetermined']}",
         f"{hc_ai['answered']} / {hc_ai['ruled_out']} / {hc_ai['undetermined']}"],
        ["Собственных вопросов следствия от ИИ", 0, len(ai_h)],
        ["Вызовов инструментов (выбрал ИИ)", f"{len(rules.get('audit', []))} (0)",
         f"{len(audit_ai)} ({sum(a.get('by') == 'agent' for a in audit_ai)})"],
        ["Обращений к модели (живых / из кэша)", "—", f"{st.get('calls', 0) - st.get('cached', 0)} / {st.get('cached', 0)}"],
        ["Резюме для руководителя", "шаблон", "написано ИИ со ссылками на F-xx" if ai.get("ai_report") else "шаблон"],
        ["Альтернативная версия событий", "нет", "есть" if ai.get("alternative_narrative") else "нет"],
    ]

    r_conf = {_norm(f["title"]): f for f in rf}
    r_rej = {_norm(f["title"]): f for f in rr}
    a_titles = {_norm(f["title"]) for f in ai_all}

    # правила сочли уликой — ИИ, проверив данные, снял (с аргументом)
    ai_dismissed = [{"id": f["id"], "title": f["title"], "reason": _last_reason(f, "llm") or _last_reason(f)}
                    for f in ar if _norm(f["title"]) in r_conf]
    # правила сняли — ИИ вернул как значимое
    ai_restored = [{"id": f["id"], "title": f["title"], "rules_reason": _last_reason(r_rej[_norm(f["title"])])}
                   for f in af if _norm(f["title"]) in r_rej]
    # находки, которых нет в выводе правил: ИИ сам связал разрозненные сигналы в выводы
    ai_new = [{"id": f["id"], "title": f["title"], "severity": f["severity"], "description": f.get("description", "")[:400],
               "evidence": len(f.get("evidence_refs") or []), "leads": len(f.get("lead_ids") or [])}
              for f in af if f.get("origin") == "agent" and _norm(f["title"]) not in r_conf and _norm(f["title"]) not in r_rej]
    # сигналы правил, которые ИИ не вынес отдельной находкой (вошли в сводные выводы или признаны несущественными)
    folded = [{"title": f["title"], "severity": f["severity"]} for f in rf if _norm(f["title"]) not in a_titles]
    # решения по вопросам следствия, которые разошлись
    r_h = {h["id"]: h for h in rules.get("hypotheses", [])}
    hyp_diff = [{"id": h["id"], "question": h["question"], "rules": r_h[h["id"]]["status"], "ai": h["status"], "reason": h.get("reason", "")}
                for h in ai.get("hypotheses", []) if h["id"] in r_h and r_h[h["id"]]["status"] != h["status"]]
    critic = [{"id": f["id"], "title": f["title"], "verdict": c["verdict"], "reason": c["reason"]} for f, c in llm_verdicts][:12]
    return {
        "metrics": metrics,
        "ai_new": ai_new,
        "ai_dismissed": ai_dismissed,
        "ai_restored": ai_restored,
        "folded": folded,
        "hyp_diff": hyp_diff,
        "ai_questions": [{"id": h["id"], "question": h["question"], "status": h["status"], "reason": h.get("reason", "")} for h in ai_h],
        "critic": critic,
        "alternative_narrative": ai.get("alternative_narrative") or "",
        "rules_duration_s": rules.get("duration_s"),
        "ai_duration_s": ai.get("duration_s"),
    }
