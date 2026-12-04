"""Формирование итоговых документов: аналитическая справка (Markdown) и черновики запросов."""
from __future__ import annotations

from datetime import datetime

SEV_RU = {"critical": "КРИТИЧЕСКИЙ", "high": "ВЫСОКИЙ", "medium": "СРЕДНИЙ", "low": "НИЗКИЙ", "info": "ИНФО"}
H_RU = {"answered": "✅ подтверждена", "ruled_out": "⊘ отброшена", "undetermined": "❔ не определена", "open": "… открыта"}


def _short(a: str) -> str:
    return f"{a[:6]}…{a[-4:]}" if len(a) > 14 else a


def _header(s: dict, kind: str) -> list[str]:
    now = datetime.now().strftime("%d.%m.%Y %H:%M")
    meta = s.get("case_meta") or {}
    L = [
        f"# Аналитическая справка по {kind}",
        "",
        f"**Кейс:** {s['title']}  ",
        f"**Идентификатор:** {s['case_id']}  ",
        f"**Сформировано:** {now} (автоматически, ИИ-агент; требует проверки следователем)  ",
        f"**Длительность анализа:** {s['duration_s']} с; {_ai_line(s)}",
        "",
    ]
    if meta.get("synthetic"):
        L += ["> ⚠️ Демонстрационный кейс: все данные синтетические, совпадения с реальными лицами и адресами случайны.", ""]
    if meta.get("description"):
        L += [f"**Фабула:** {meta['description']}", ""]
    return L


def _ai_line(s: dict) -> str:
    st = s.get("llm_stats") or {}
    if not s.get("llm_used"):
        return "ИИ-агент не использовался (детерминированный режим правил)"
    origins = {}
    for f in s["findings"] + s["rejected"]:
        origins[f.get("origin", "rules")] = origins.get(f.get("origin", "rules"), 0) + 1
    return (f"ИИ-агент: {st.get('provider') or 'LLM'}, шагов {st.get('agent_steps', 0)}, обращений к модели {st.get('calls', 0)}; "
            f"находок сдано ИИ — {origins.get('agent', 0)}, добрано аудитом покрытия — {origins.get('coverage_audit', 0)}")


def _ai_block(s: dict) -> list[str]:
    ai = s.get("ai_report")
    L = ["## 1. Резюме", ""]
    if ai:
        L += [ai["executive_summary"], ""]
        if ai["key_conclusions"]:
            L += ["**Ключевые выводы (с привязкой к находкам):**", ""]
            L += [f"- {c['text']} _({', '.join(c['finding_ids'])})_" for c in ai["key_conclusions"]]
            L.append("")
    else:
        top = s["findings"][:6]
        L += ["Автоматическое резюме по подтверждённым находкам:", ""]
        L += [f"- **[{SEV_RU[f['severity']]}]** {f['title']} _({f['id']})_" for f in top]
        L.append("")
    return L


def _findings(s: dict, n: int) -> list[str]:
    L = [f"## {n}. Подтверждённые находки", ""]
    for f in s["findings"]:
        L += [f"### {f['id']} · [{SEV_RU[f['severity']]}] {f['title']}", "",
              f"{f['description']}", "",
              f"- Уверенность: {int(f['confidence'] * 100)}%; категория: {f['category']}" + (f"; MITRE ATT&CK: {', '.join(f['mitre'])}" if f.get("mitre") else ""),
              f"- Период: {f.get('first_seen') or '—'} — {f.get('last_seen') or '—'}" if f.get("first_seen") else "",
              f"- Доказательная база (audit-лог): {', '.join(f['evidence_refs'])}",
              ]
        if f["artifacts"]:
            L.append("- Артефакты: " + "; ".join(f"`{a[:120]}`" for a in f["artifacts"][:6]))
        for c in f["critique"]:
            L.append(f"- Самопроверка ({ {'llm': 'ИИ', 'rules': 'правило', 'gate': 'гейт', 'audit': 'аудит'}.get(c['by'], c['by']) }): {c['verdict']} — {c['reason']}")
        L.append("")
    return L


def _rejected(s: dict, n: int) -> list[str]:
    L = [f"## {n}. Отсеянные гипотезы и ложные срабатывания", ""]
    if not s["rejected"]:
        return L + ["Ложных срабатываний не выявлено.", ""]
    L += ["| ID | Исходная сработка | Причина снятия |", "|---|---|---|"]
    for f in s["rejected"]:
        reason = f["critique"][-1]["reason"] if f["critique"] else ""
        L.append(f"| {f['id']} | {f['title']} | {reason} |")
    downgraded = [f for f in s["findings"] if f["status"] == "downgraded"]
    if downgraded:
        L += ["", "**Понижены в значимости:**", ""]
        L += [f"- {f['id']} {f['title']} — {f['critique'][-1]['reason']}" for f in downgraded]
    if s.get("alternative_explanations"):
        L += ["", "**Альтернативные объяснения (ИИ «адвокат дьявола»):**", ""] + [f"- {x}" for x in s["alternative_explanations"]]
    if s.get("alternative_narrative"):
        L += ["", "**Альтернативная версия событий и её проверка:**", "", s["alternative_narrative"]]
    return L + [""]


def _hypotheses(s: dict, n: int) -> list[str]:
    L = [f"## {n}. Проверка гипотез", "", "| # | Вопрос | Решение | Обоснование |", "|---|---|---|---|"]
    for h in s["hypotheses"]:
        L.append(f"| {h['id']}{' (ИИ)' if h['source'] == 'llm' else ''} | {h['question']} | {H_RU.get(h['status'], h['status'])} | {h['reason']} |")
    return L + [""]


def _next(s: dict, n: int, default: list[str]) -> list[str]:
    ai = s.get("ai_report") or {}
    L = [f"## {n}. Следственные версии и рекомендуемые действия", ""]
    if ai.get("investigative_versions"):
        L += ["**Версии:**", ""] + [f"- {x}" for x in ai["investigative_versions"]] + [""]
    L += ["**Действия:**", ""] + [f"- {x}" for x in (ai.get("next_steps") or default)]
    return L + [""]


def _audit(s: dict, n: int) -> list[str]:
    L = [f"## {n}. Журнал вызовов инструментов (provenance)", "", "| ID | Инструмент | Статус | Хэш вывода | мс |", "|---|---|---|---|---|"]
    for a in s["audit"]:
        L.append(f"| {a['tool_call_id']} | {a['tool']} | {a['status']} | `{a.get('output_hash', a.get('error', ''))[:24]}` | {a.get('duration_ms', '')} |")
    return L + [""]


def forensic_markdown(s: dict) -> str:
    L = _header(s, "инциденту информационной безопасности (цифровая криминалистика)")
    L += _ai_block(s)
    L += ["## 2. Исследованные объекты", "", "| Файл | Тип | Записей | SHA-256 |", "|---|---|---|---|"]
    for m in s.get("manifest", []):
        L.append(f"| {m['file']} | {m['type']} | {m['records']} | `{m['sha256'][:16]}…` |")
    L.append("")
    L += ["## 3. Хронология ключевых событий (UTC)", "", "| Время | Источник | Событие | Находка |", "|---|---|---|---|"]
    for e in [e for e in s.get("timeline", []) if e["status"] != "rejected"][:60]:
        text = e["text"].replace("|", "\\|")[:150]
        L.append(f"| {e['ts']} | {e['source']} | `{text}` | {e['finding_id']} |")
    L.append("")
    L += ["## 4. Индикаторы компрометации (IoC)", "", "| Тип | Значение | Значимость | Находки |", "|---|---|---|---|"]
    for i in s.get("iocs", []):
        L.append(f"| {i['type']} | `{i['value']}` | {SEV_RU[i['severity']]} | {', '.join(i['findings'])} |")
    L.append("")
    if s.get("mitre"):
        L += ["**Техники MITRE ATT&CK:** " + ", ".join(f"{m['id']} ×{m['count']}" for m in s["mitre"]), ""]
    L += _findings(s, 5) + _rejected(s, 6) + _hypotheses(s, 7)
    L += _next(s, 8, [
        "Изолировать узел, снять образ диска и оперативной памяти до перезагрузки",
        "Заблокировать выявленные внешние IP на периметре; сменить пароли скомпрометированных учётных записей",
        "Удалить созданные учётные записи, cron-задания и SSH-ключи злоумышленника после фиксации",
        "Направить запросы провайдерам/хостингу владельцев внешних IP о данных абонентов и логах",
        "Назначить компьютерно-техническую экспертизу; оценить объём утёкших данных",
    ])
    L += _audit(s, 9)
    return "\n".join(L)


def crypto_markdown(s: dict) -> str:
    L = _header(s, "трассировке криптоактивов (мошенничество / вывод средств)")
    t = s.get("taint", {})
    L += _ai_block(s)
    L += ["## 2. Параметры трассировки", "",
          f"- Исходный адрес: `{s.get('seed')}`",
          f"- Сеть/токен: USDT; источник данных: {s.get('data_source')}",
          f"- Параметры: хопов {s['inputs'].get('hops')}, мин. сумма {s['inputs'].get('min_amount') or 0}, окно {s['inputs'].get('start') or '—'} … {s['inputs'].get('end') or '—'}",
          f"- Узлов в графе: {len(s.get('graph', {}).get('nodes', []))}, связей: {len(s.get('graph', {}).get('edges', []))}", ""]
    if s.get("victim_tx"):
        v = s["victim_tx"]
        L += [f"- Транзакция потерпевшего: `{v['hash']}` — {v['amount']:,.2f} {v['token']} {v['from']} → {v['to']} ({v['ts']} UTC)", ""]
    L += ["## 3. Движение средств потерпевших (pro-rata)", "",
          f"Получено исходным адресом от потерпевших: **{t.get('stolen_total', 0):,.2f} USDT**.", "",
          "| Точка вывода / сокрытия | Адрес | Средства потерпевших, USDT |", "|---|---|---|"]
    nodes = {n["id"]: n for n in s.get("graph", {}).get("nodes", [])}
    for a, v in sorted(t.get("exits", {}).items(), key=lambda x: -x[1]):
        L.append(f"| {nodes.get(a, {}).get('label') or '—'} | `{a}` | {v:,.2f} |")
    if t.get("remaining"):
        L += ["", "**Остатки на кошельках цепочки (возможна заморозка/арест):**", ""]
        L += [f"- `{a}` ({nodes.get(a, {}).get('role_ru', '')}): {v:,.2f} USDT" for a, v in sorted(t["remaining"].items(), key=lambda x: -x[1])]
    L.append("")
    if s.get("paths"):
        L += ["**Ключевые цепочки:**", ""]
        for p in s["paths"][:6]:
            L.append("- " + " → ".join(f"{_short(a)}" + (f" ({nodes[a]['label']})" if nodes.get(a, {}).get("label") else "") for a in p["path"]) + f" — ≈{p['amount']:,.0f} USDT")
        L.append("")
    L += ["## 4. Роли узлов", "", "| Адрес | Роль | Получено (всего) | Средства потерпевших | Риск |", "|---|---|---|---|---|"]
    for n in sorted(nodes.values(), key=lambda n: -n["risk"])[:40]:
        L.append(f"| `{n['id']}` | {n['role_ru']}{' — ' + n['label'] if n['label'] else ''} | {n['in_sum']:,.2f} | {n['tainted']:,.2f} | {n['risk']} |")
    L.append("")
    if s.get("behavior"):
        b = s["behavior"]
        L += ["**Поведенческий профиль:** активность " + f"{b['window_utc'][0]:02d}:00–{b['window_utc'][1]:02d}:00 UTC" +
              (f", вероятный часовой пояс оператора {b['tz_guess']}" if b.get("tz_guess") else ""), ""]
    L += _findings(s, 5) + _rejected(s, 6) + _hypotheses(s, 7)
    L += _next(s, 8, [
        "Направить запросы в биржи/обменники (черновики ниже) о KYC-данных владельцев депозитных адресов, IP-логах и связанных аккаунтах",
        "Одновременно запросить временную блокировку средств на выявленных депозитах",
        "Для средств, ушедших через мост, продолжить трассировку в сети назначения",
        "Сопоставить время операций с биллингом/логами связи подозреваемых",
        "Опросить потерпевших о каналах связи с «менеджерами» площадки",
    ])
    for r in s.get("requests", []):
        L += ["---", "", r["text"], ""]
    L += _audit(s, 9)
    return "\n".join(L)


def draft_requests(graph: dict, taint_res: dict, seed: str, case_title: str) -> list[dict]:
    nodes = {n["id"]: n for n in graph["nodes"]}
    by_org: dict[str, list[dict]] = {}
    for a, amt in taint_res["exits"].items():
        n = nodes.get(a)
        if not n or n["role"] != "exit":
            continue
        org = (n["label"] or "Сервис").split(" — ")[0]
        by_org.setdefault(org, []).append({"address": a, "tainted": amt, "n": n})
    out = []
    edges = graph["edges"]
    for org, items in by_org.items():
        txl = []
        for it in items:
            for e in edges:
                if e["target"] == it["address"]:
                    txl += [f"   - {t['ts']} UTC, {t['amount']:,.2f} USDT, tx `{t['hash']}`" for t in e["txs"][:8]]
        total = sum(i["tainted"] for i in items)
        text = "\n".join([
            f"### ЗАПРОС о предоставлении информации — {org}",
            "",
            "[Наименование органа]  ",
            "Исх. № ____ от «__» ________ 20__ г.  ",
            f"Кому: службе комплаенса / по работе с правоохранительными органами «{org}»",
            "",
            f"В производстве [подразделение] находится уголовное дело № ________, возбуждённое по признакам мошенничества "
            f"(«{case_title}»). В ходе анализа блокчейн-транзакций установлено, что денежные средства потерпевших "
            f"в объёме ≈{total:,.2f} USDT (TRC-20) поступили на следующие адреса, обслуживаемые Вашей организацией:",
            "",
            *[f"- `{i['address']}` — ≈{i['tainted']:,.2f} USDT" for i in items],
            "",
            "Транзакции зачисления:",
            *txl[:20],
            "",
            "На основании [ссылка на норму закона] прошу в срок до ________ предоставить:",
            "1. Данные KYC владельца(ев) аккаунта(ов), к которым привязаны указанные адреса (ФИО, документ, контакты, дата регистрации).",
            "2. IP-адреса, идентификаторы устройств и журналы входов за период с ________ по ________.",
            "3. Сведения о выводе средств с аккаунта (реквизиты, адреса, банковские карты, P2P-контрагенты).",
            "4. Связанные аккаунты (общие устройства, IP, реквизиты).",
            "5. Обеспечить сохранность данных и рассмотреть временную блокировку остатков средств на аккаунте.",
            "",
            "Исполнитель: ____________________ тел. ____________",
            "",
            "_Черновик сформирован автоматически и подлежит проверке и подписанию уполномоченным лицом._",
        ])
        out.append({"org": org, "addresses": [i["address"] for i in items], "amount": round(total, 2), "text": text})
    return out
