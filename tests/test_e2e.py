"""Сквозные тесты MVP: оба демо-кейса, валидация, provenance-гейт, LLM-слой (фейковый клиент), фолбэк API."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
os.environ["DEMO_STEP_DELAY"] = "0"
os.environ["LLM_ENABLED"] = "0"
os.environ["DB_PATH"] = str(Path(tempfile.mkdtemp()) / "test.sqlite3")
sys.path.insert(0, str(ROOT / "backend"))

import httpx  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.agent import agentic, llm  # noqa: E402
from app.agent.llm_providers import ToolCall, Turn  # noqa: E402
from app.agent.engine import Investigation, run_investigation  # noqa: E402
from app.config import DEMO_DIR, settings  # noqa: E402
from app.crypto.pipeline import CryptoPipeline  # noqa: E402
from app.main import app  # noqa: E402

client = TestClient(app)
PHASE_KEYS = ["catalog", "extraction", "correlation", "narrative", "report"]
settings.llm_cache = False
CRYPTO_META = json.loads((DEMO_DIR / "crypto_p2p_scam.json").read_text(encoding="utf-8"))["meta"]


def wait_done(cid: str, timeout: float = 30) -> dict:
    t0 = time.time()
    while time.time() - t0 < timeout:
        c = client.get(f"/api/cases/{cid}").json()
        if c["status"] != "running":
            return c
        time.sleep(0.1)
    raise AssertionError("расследование не завершилось вовремя")


def phases_done(case: dict) -> list[str]:
    return [e["data"]["phase"] for e in case["events"] if e["type"] == "phase_end"]


# ------------------------------------------------------------------ Режим 1
def test_forensics_demo_end_to_end():
    r = client.post("/api/investigations/forensics", data={"demo": "forensics_webserver", "use_llm": "false"})
    assert r.status_code == 200
    case = wait_done(r.json()["case_id"])
    assert case["status"] == "done", [e["message"] for e in case["events"] if e["type"] == "error"]
    res = case["result"]
    assert phases_done(case) == PHASE_KEYS
    titles = " ".join(f["title"] for f in res["findings"])
    assert "203.0.113.45" in titles and "backup" in titles          # подбор + вход
    assert "198.51.100.77" in titles                                 # утечка
    assert "маячок C2" in titles                                     # C2
    rejected = " ".join(f["title"] for f in res["rejected"])
    for noise in ("66.249.66.1", "10.10.0.50", "10.10.0.5", "10.10.2.10", "ivanov"):
        assert noise in rejected, f"шум {noise} не отсеян"
    assert all(h["status"] != "open" for h in res["hypotheses"])
    assert res["timeline"] and res["iocs"] and res["graph"]["nodes"]
    assert not any(n["id"] == "ip:10.10.1.15" for n in res["graph"]["nodes"])  # IP узла слит с host
    # каждая находка ссылается на успешные вызовы из audit-лога
    ok = {a["tool_call_id"] for a in res["audit"] if a["status"] == "ok"}
    assert all(set(f["evidence_refs"]) <= ok for f in res["findings"] + res["rejected"])
    md = client.get(f"/api/cases/{case['id']}/export.md")
    assert md.status_code == 200 and "Аналитическая справка" in md.text and "Отсеянные гипотезы" in md.text
    js = client.get(f"/api/cases/{case['id']}/export.json")
    assert js.status_code == 200 and json.loads(js.text)["id"] == case["id"]


def test_forensics_upload_custom_files():
    files = [("files", ("auth.log", (DEMO_DIR / "forensics_webserver" / "auth.log").read_bytes(), "text/plain"))]
    r = client.post("/api/investigations/forensics", files=files, data={"use_llm": "false"})
    case = wait_done(r.json()["case_id"])
    assert case["status"] == "done"
    assert any("backup" in f["title"] for f in case["result"]["findings"])


def test_upload_validation():
    r = client.post("/api/investigations/forensics", files=[("files", ("evil.exe", b"MZ\x00\x00", "application/octet-stream"))])
    assert r.status_code == 400
    r = client.post("/api/investigations/forensics", data={"use_llm": "false"})
    assert r.status_code == 400
    r = client.post("/api/investigations/forensics", files=[("files", ("bin.log", b"\x00\x01\x02" * 10, "text/plain"))], data={"use_llm": "false"})
    case = wait_done(r.json()["case_id"])
    assert case["status"] == "error"  # бинарь отклонён валидатором, интерфейс не падает


# ------------------------------------------------------------------ Режим 2
@pytest.mark.parametrize("target", [CRYPTO_META["seed"], CRYPTO_META["victim_tx_example"]])
def test_crypto_demo_end_to_end(target):
    r = client.post("/api/investigations/crypto", json={"target": target, "hops": 3, "demo": "crypto_p2p_scam", "live": False, "use_llm": False})
    assert r.status_code == 200
    case = wait_done(r.json()["case_id"])
    assert case["status"] == "done", [e["message"] for e in case["events"] if e["type"] == "error"]
    res = case["result"]
    assert phases_done(case) == PHASE_KEYS
    roles = {n["id"]: n["role"] for n in res["graph"]["nodes"]}
    gt = CRYPTO_META["roles_ground_truth"]
    assert roles[gt["collector"]] == "seed"
    assert all(roles[d] == "drop" for d in gt["drops"])
    assert roles[gt["consolidation"]] == "consolidation"
    assert roles[gt["poison"]] == "excluded"
    assert res["taint"]["stolen_total"] > 40000
    assert sum(res["taint"]["exits"].values()) / res["taint"]["stolen_total"] > 0.9
    rej = " ".join(c["reason"] for f in res["rejected"] for c in f["critique"])
    assert "address poisoning" in rej and "причинно-следственной" in rej and "Биржа A" in rej
    assert len(res["requests"]) >= 2 and "KYC" in res["requests"][0]["text"]
    assert res["behavior"]["tz_guess"] == "UTC+3"
    assert client.get(f"/api/cases/{case['id']}/export.md").status_code == 200


def test_crypto_bad_input():
    assert client.post("/api/investigations/crypto", json={"target": "это не адрес никакого кошелька"}).status_code == 400


def test_live_api_failure_falls_back_to_offline(monkeypatch):
    def boom(*a, **kw):
        raise httpx.ConnectError("нет сети")
    monkeypatch.setattr(httpx, "get", boom)
    params = {"target": CRYPTO_META["seed"], "hops": 2, "min_amount": 0, "live": True, "use_llm": False}
    inv = Investigation("T-FALLBACK", "crypto", "fallback", params)
    run_investigation(inv, CryptoPipeline(params, DEMO_DIR / "crypto_p2p_scam.json"))
    assert inv.status == "done"
    assert any("Tronscan недоступен" in e["message"] for e in inv.events)
    assert len(inv.result["graph"]["nodes"]) > 10


# ------------------------------------------------------------------ движок
def test_provenance_gate_rejects_unbacked_findings():
    inv = Investigation("T-PROV", "forensics", "t", {})
    assert inv.add_finding(title="выдумка", description="", severity="high", confidence=0.9, category="x", evidence_refs=["TC-999"]) is None
    inv.tool("noop", lambda: {"ok": 1})
    assert inv.add_finding(title="факт", description="", severity="high", confidence=0.9, category="x", evidence_refs=["TC-001"]) is not None
    inv.tool("fail", lambda: 1 / 0)
    assert inv.add_finding(title="на ошибке", description="", severity="high", confidence=0.9, category="x", evidence_refs=["TC-002"]) is None


class FakeProvider:
    """Сценарный провайдер: имитирует модель, вызывающую инструменты (без сети)."""
    name = "fake"
    label = "fake-model"

    def __init__(self, script=None, structured=None, routes=None):
        self.script = list(script or [])
        self.structured = structured or {}
        self.routes = routes or {}  # {подстрока задачи сессии: свой сценарий} — для параллельных агентов
        self.seen_results = []

    def user(self, text):
        return {"role": "user", "text": text}

    def tool_results(self, results):
        self.seen_results += [r for _, r in results]
        return [{"role": "tool", "results": [r for _, r in results]}]

    def generate(self, system, history, tools=None, schema=None, thinking=None):
        if schema is not None:
            key = next(k for k in self.structured if k in schema.get("required", []))
            return {"role": "assistant"}, Turn(text=json.dumps(self.structured[key], ensure_ascii=False), model="fake")
        task = history[0].get("text", "") if history else ""
        script = next((r for k, r in self.routes.items() if k in task), self.script)
        step = script.pop(0) if script else [("finish", {"summary": "готово"})]
        if callable(step):
            step = step(self)
        calls = [ToolCall(f"c{i}", n, {**a, "rationale": "тест"}) for i, (n, a) in enumerate(step)]
        return {"role": "assistant", "calls": [c.name for c in calls]}, Turn(calls=calls, model="fake")


def _use(monkeypatch, fake):
    monkeypatch.setattr(agentic, "get_provider", lambda: fake)
    monkeypatch.setattr(llm, "get_provider", lambda: fake)


def test_llm_layer_is_bound_to_facts(monkeypatch):
    inv = Investigation("T-LLM", "forensics", "t", {"use_llm": True})
    inv.tool("noop", lambda: 1)
    f1 = inv.add_finding(title="A", description="", severity="medium", confidence=0.7, category="x", evidence_refs=["TC-001"])
    critique = {"verdicts": [{"finding_id": f1.id, "verdict": "reject", "new_severity": "unchanged", "reason": "шум"},
                             {"finding_id": "F-99", "verdict": "reject", "new_severity": "unchanged", "reason": "галлюцинация"}],
                "alternative_explanations": ["тест"], "alternative_narrative": "невиновная версия"}
    _use(monkeypatch, FakeProvider(structured={"verdicts": critique}))
    llm.llm_critique(inv, {})
    assert inv.findings[f1.id].status == "rejected"
    assert any("F-99" in e["message"] and e["type"] == "provenance_rejected" for e in inv.events)
    f2 = inv.add_finding(title="B", description="", severity="high", confidence=0.8, category="x", evidence_refs=["TC-001"])
    report = {"executive_summary": "s", "investigative_versions": [], "next_steps": [],
              "key_conclusions": [{"text": "ok", "finding_ids": [f2.id]}, {"text": "без опоры", "finding_ids": ["F-77"]}]}
    _use(monkeypatch, FakeProvider(structured={"executive_summary": report}))
    out = llm.llm_report(inv, {})
    assert [c["text"] for c in out["key_conclusions"]] == ["ok"]
    assert inv.llm_used


def _last_tc(fake):
    return next(r["tool_call_id"] for r in reversed(fake.seen_results) if r.get("tool_call_id"))


def test_agent_drives_forensics_with_provenance(monkeypatch):
    """ИИ-агент сам ищет, сдаёт находки и отклоняет шум; выдуманные ссылки отсекаются гейтом."""
    script = [
        [("search_logs", {"query": "Accepted password"}), ("list_leads", {})],
        lambda f: [("submit_finding", {"title": "Выдумка", "description": "x", "severity": "high", "confidence": 0.9, "evidence_refs": ["TC-999"]}),
                   ("submit_finding", {"title": "Успешный вход после подбора (ИИ)", "description": "по данным поиска", "severity": "critical",
                                       "confidence": 0.9, "evidence_refs": [_last_tc(f)], "entities": ["ip:203.0.113.45"]}),
                   ("search_logs", {"query": "Googlebot"})],
        lambda f: [("dismiss_lead", {"lead_id": next(l["id"] for r in f.seen_results for l in (r.get("result") or {}).get("leads", [])
                                                      if "66.249.66.1" in l["title"]),
                                     "reason": "IP из опубликованного диапазона Googlebot", "evidence_refs": [_last_tc(f)]})],
        [("finish", {"summary": "извлечение завершено"})],
        # межсистемная фаза: закрываем H6 как ruled_out со ссылкой на поиск, H1 — без находок (должно быть отклонено)
        [("search_logs", {"query": "history -c"})],
        lambda f: [("resolve_question", {"question_id": "H1", "status": "answered", "reason": "без находок"}),
                   ("resolve_question", {"question_id": "H-AI1", "status": "ruled_out", "reason": "проверено", "evidence_refs": [_last_tc(f)]})],
        [("finish", {"summary": "ok"})],
    ]
    structured = {
        "input_assessment": {"input_assessment": "логи веб-сервера", "extra_hypotheses": ["Тестовый вопрос ИИ"], "priorities": ["auth.log"]},
        "verdicts": {"verdicts": [], "alternative_explanations": [], "alternative_narrative": "администратор работал штатно — опровергается"},
        "executive_summary": {"executive_summary": "итог", "key_conclusions": [], "investigative_versions": [], "next_steps": []},
    }
    fake = FakeProvider(script, structured, routes={"хост и сеть": []})  # второй параллельный аналитик сразу завершает
    _use(monkeypatch, fake)
    r = client.post("/api/investigations/forensics", data={"demo": "forensics_webserver", "use_llm": "true"})
    case = wait_done(r.json()["case_id"])
    assert case["status"] == "done", [e["message"] for e in case["events"] if e["type"] == "error"]
    res = case["result"]
    assert phases_done(case) == PHASE_KEYS
    types = [e["type"] for e in case["events"]]
    assert "agent_action" in types and "agent_start" in types
    assert any(e["type"] == "provenance_rejected" and "Выдумка" in e["message"] for e in case["events"])
    ai = [f for f in res["findings"] if f["origin"] == "agent"]
    assert any("ИИ" in f["title"] for f in ai)
    assert any(f["origin"] == "agent" and "66.249.66.1" in f["title"] for f in res["rejected"])
    # агентские вызовы попали в audit-лог с пометкой by=agent; meta-вызовы не являются уликами
    assert any(a["by"] == "agent" and a["tool"] == "search_logs" for a in res["audit"])
    ok = {a["tool_call_id"] for a in res["audit"] if a["status"] == "ok" and a.get("kind", "evidence") == "evidence"}
    assert all(set(f["evidence_refs"]) <= ok for f in res["findings"] + res["rejected"])
    hyp = {h["id"]: h for h in res["hypotheses"]}
    assert hyp["H-AI1"]["status"] == "ruled_out"
    assert hyp["H1"]["status"] == "answered" and "[ИИ]" not in hyp["H1"]["reason"]  # answered без находок ИИ не принят
    assert res["llm_stats"]["agent_steps"] >= 4 and res["alternative_narrative"]
    # незатронутые агентом зацепки добраны аудитом покрытия и прошли самопроверку
    assert any(f["origin"] == "coverage_audit" for f in res["findings"] + res["rejected"])
    # экстракция шла двумя параллельными сессиями ИИ-аналитиков
    roles = [s["role"] for s in res["llm_stats"]["sessions"] if s["phase"] == "extraction"]
    assert any("периметр" in r for r in roles) and any("хост и сеть" in r for r in roles)
    # «чёрный ящик»: каждое обращение к модели записано — что получила, что ответила (вызовы функций), системная инструкция
    calls = [e["data"] for e in case["events"] if e["type"] == "llm_call"]
    assert len(calls) >= res["llm_stats"]["calls"] > 0
    assert any(c["response"]["function_calls"] for c in calls) and any(c.get("system") for c in calls)
    assert any(r["kind"] == "tool_result" for c in calls for r in c["request"])
    # сравнение «ИИ против правил» на тех же данных
    comp = client.post(f"/api/cases/{case['id']}/compare")
    assert comp.status_code == 200, comp.text
    comp = comp.json()
    assert any("ИИ" in f["title"] for f in comp["ai_new"])                    # вывод, которого нет у правил
    assert any(q["id"] == "H-AI1" for q in comp["ai_questions"])              # собственный вопрос следствия ИИ
    assert dict((m[0], m[1]) for m in comp["metrics"])["Находок сформулировал ИИ"] == 0
    assert client.post(f"/api/cases/{case['id']}/compare").json() == comp     # результат сохранён в деле
    assert client.get(f"/api/cases/{case['id']}").json()["result"]["comparison"] == comp


def test_agent_failure_falls_back_to_rules(monkeypatch):
    class Broken(FakeProvider):
        def generate(self, *a, **kw):
            from app.agent.llm_providers import LLMError
            raise LLMError("429 квота исчерпана")
    _use(monkeypatch, Broken())
    r = client.post("/api/investigations/forensics", data={"demo": "forensics_webserver", "use_llm": "true"})
    case = wait_done(r.json()["case_id"])
    assert case["status"] == "done"
    assert "66.249.66.1" in " ".join(f["title"] for f in case["result"]["rejected"])
    assert any("фолбэк" in e["message"] or "детерминированных" in e["message"] for e in case["events"])


def test_limits_are_enforced():
    r = client.post("/api/investigations/crypto", json={"target": CRYPTO_META["seed"], "hops": 6, "demo": "crypto_p2p_scam", "live": False, "use_llm": False})
    case = wait_done(r.json()["case_id"])
    assert case["result"]["inputs"]["hops"] <= settings.max_hops


def test_gemini_key_pool_rotates_on_rate_limit(monkeypatch):
    """При 429 запрос мгновенно уходит на следующий ключ той же модели — без ожидания и без смены модели."""
    import httpx
    from app.agent import llm_providers as lp

    seen = []

    class R:
        def __init__(self, code, body):
            self.status_code, self._body, self.text = code, body, json.dumps(body)

        def json(self):
            return self._body

    def fake_post(url, headers, json, timeout):  # noqa: A002
        seen.append((url.split("/models/")[1].split(":")[0], headers["x-goog-api-key"]))
        if headers["x-goog-api-key"] == "k1":
            return R(429, {"error": {"message": "quota", "details": [{"retryDelay": "40s"}]}})
        return R(200, {"candidates": [{"content": {"role": "model", "parts": [{"text": "ok"}]}, "finishReason": "STOP"}]})

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr(lp.time, "sleep", lambda s: (_ for _ in ()).throw(AssertionError("не должно ждать")))
    prov = lp.GeminiProvider(["k1", "k2"], ["gemini-3-flash-preview", "gemini-2.5-flash"])
    _, turn = prov.generate("sys", [prov.user("hi")])
    assert turn.text == "ok" and turn.model == "gemini-3-flash-preview"
    assert seen == [("gemini-3-flash-preview", "k1"), ("gemini-3-flash-preview", "k2")]
    _, turn = prov.generate("sys", [prov.user("hi")])  # k1 «остыл» — сразу идём на k2
    assert seen[-1] == ("gemini-3-flash-preview", "k2") and len(seen) == 3


# ------------------------------------------------------------------ каталог кейсов для жюри
def test_demo_catalog_has_choice_per_mode():
    demos = client.get("/api/demos").json()
    by_mode = {m: [d for d in demos if d["mode"] == m] for m in ("forensics", "crypto")}
    assert len(by_mode["forensics"]) >= 3 and len(by_mode["crypto"]) >= 3
    assert by_mode["forensics"][0]["id"] == "forensics_webserver" and by_mode["crypto"][0]["id"] == "crypto_p2p_scam"
    assert all(d.get("tagline") and d.get("difficulty") and d.get("tags") for d in demos)


@pytest.mark.parametrize("demo,must_find,must_reject,ruled_out", [
    ("forensics_miner", ["203.0.113.140", "jenkins", "198.51.100.150", "/tmp"], ["10.20.0.5", "10.20.0.50", "10.20.2.10", "sidorov"], "H5"),
    ("forensics_insider", ["petrov", "rclone", "198.51.100.210", "mysqldump"], ["10.30.0.5", "10.30.0.50", "10.30.2.10", "kuznetsov"], "H4"),
])
def test_extra_forensics_cases(demo, must_find, must_reject, ruled_out):
    case = wait_done(client.post("/api/investigations/forensics", data={"demo": demo, "use_llm": "false"}).json()["case_id"])
    assert case["status"] == "done"
    res = case["result"]
    found = " ".join(f["title"] for f in res["findings"])
    rejected = " ".join(f["title"] for f in res["rejected"])
    assert all(x in found for x in must_find), found
    assert all(x in rejected for x in must_reject), rejected
    hyp = {h["id"]: h["status"] for h in res["hypotheses"]}
    assert hyp[ruled_out] == "ruled_out" and "open" not in hyp.values()


@pytest.mark.parametrize("demo", ["crypto_evm_drainer", "crypto_pig_butchering"])
def test_extra_crypto_cases(demo):
    meta = json.loads((DEMO_DIR / f"{demo}.json").read_text(encoding="utf-8"))["meta"]
    case = wait_done(client.post("/api/investigations/crypto", json={"target": meta["seed"], "hops": 3, "demo": demo,
                                                                    "live": False, "use_llm": False}).json()["case_id"])
    assert case["status"] == "done", [e["message"] for e in case["events"] if e["level"] == "error"]
    res = case["result"]
    roles = {n["id"]: n["role"] for n in res["graph"]["nodes"]}
    gt = meta["roles_ground_truth"]
    assert roles[gt["collector"]] == "seed" and roles[gt["poison"]] == "excluded"
    assert all(roles[d] == "drop" for d in gt["drops"])
    assert sum(res["taint"]["exits"].values()) / res["taint"]["stolen_total"] > 0.9  # деньги прослежены до точек вывода
    rej = " ".join(c["reason"] for f in res["rejected"] for c in f["critique"])
    assert "address poisoning" in rej and "причинно-следственной" in rej
    assert len(res["requests"]) >= 2


def test_forensics_zip_upload_flat_and_nested():
    import io
    import zipfile
    base = DEMO_DIR / "forensics_miner"
    for prefix in ("", "evidence/build-02/"):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            for f in base.iterdir():
                if f.name != "case.json":
                    z.write(f, prefix + f.name)
        r = client.post("/api/investigations/forensics", files=[("files", ("logs.zip", buf.getvalue(), "application/zip"))], data={"use_llm": "false"})
        case = wait_done(r.json()["case_id"])
        assert case["status"] == "done"
        assert len(case["result"]["evidence"]) == 5
        assert any("203.0.113.140" in f["title"] for f in case["result"]["findings"])
    r = client.post("/api/investigations/forensics", files=[("files", ("bad.zip", b"PK\x03\x04garbage", "application/zip"))], data={"use_llm": "false"})
    case = wait_done(r.json()["case_id"])
    assert case["status"] == "error" and any("повреждён" in e["message"] for e in case["events"])


# ------------------------------------------------------------------ доказательство работы ИИ
def test_live_mode_bypasses_llm_cache(monkeypatch):
    from app.agent.llm_providers import Conversation

    class Counting(FakeProvider):
        n = 0

        def generate(self, *a, **kw):
            Counting.n += 1
            return {"role": "assistant", "text": "ok"}, Turn(text="ok", model="fake")

    monkeypatch.setattr(settings, "llm_cache", True)
    prov = Counting()
    for _ in range(2):
        Conversation(prov, "sys-live-test").send(user_text="одинаковый запрос")
    assert Counting.n == 1                       # второй раз — из кэша
    c = Conversation(prov, "sys-live-test", use_cache=False)
    t = c.send(user_text="одинаковый запрос")
    assert Counting.n == 2 and not t.cached      # живой прогон всегда идёт к модели
    assert c.records[0]["cached"] is False and c.records[0]["response"]["text"] == "ok"


def test_rules_only_case_cannot_be_compared():
    case = wait_done(client.post("/api/investigations/forensics", data={"demo": "forensics_webserver", "use_llm": "false"}).json()["case_id"])
    assert client.post(f"/api/cases/{case['id']}/compare").status_code == 400


def test_shuffled_forensics_variant_keeps_scenario():
    base = wait_done(client.post("/api/investigations/forensics", data={"demo": "forensics_miner", "use_llm": "false"}).json()["case_id"])
    case = wait_done(client.post("/api/investigations/forensics", data={"demo": "forensics_miner", "use_llm": "false", "shuffle": "true"}).json()["case_id"])
    assert case["status"] == "done"
    res, ref = case["result"], base["result"]
    assert res["inputs"]["variant"] and res["inputs"]["variant_summary"]["ip_changed"] > 5
    titles = " ".join(f["title"] for f in res["findings"] + res["rejected"])
    assert "203.0.113.140" not in titles and "10.20.0.5" not in titles     # старых адресов нет
    assert len(res["findings"]) == len(ref["findings"]) and len(res["rejected"]) == len(ref["rejected"])
    assert {h["id"]: h["status"] for h in res["hypotheses"]} == {h["id"]: h["status"] for h in ref["hypotheses"]}
    auth = client.get(f"/api/cases/{case['id']}/files/auth.log").text
    assert "203.0.113.140" not in auth and "Accepted" in auth


@pytest.mark.parametrize("demo", ["crypto_p2p_scam", "crypto_evm_drainer", "crypto_pig_butchering"])
def test_shuffled_crypto_variant_keeps_scenario(demo):
    meta = json.loads((DEMO_DIR / f"{demo}.json").read_text(encoding="utf-8"))["meta"]
    body = {"target": meta["seed"], "hops": 3, "demo": demo, "live": False, "use_llm": False}
    ref = wait_done(client.post("/api/investigations/crypto", json=body).json()["case_id"])["result"]
    case = wait_done(client.post("/api/investigations/crypto", json={**body, "shuffle": True}).json()["case_id"])
    assert case["status"] == "done", [e["message"] for e in case["events"] if e["level"] == "error"]
    res = case["result"]
    assert res["inputs"]["target"] != meta["seed"] and res["seed"] == res["inputs"]["target"]
    assert meta["seed"] not in json.dumps(res["graph"])
    assert sorted(n["role"] for n in res["graph"]["nodes"]) == sorted(n["role"] for n in ref["graph"]["nodes"])
    assert abs(sum(res["taint"]["exits"].values()) - sum(ref["taint"]["exits"].values())) < 1
    assert res["behavior"]["tz_guess"] == ref["behavior"]["tz_guess"]
    rej = " ".join(c["reason"] for f in res["rejected"] for c in f["critique"])
    assert "address poisoning" in rej
