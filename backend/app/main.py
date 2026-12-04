"""FastAPI: API расследований, поток шагов агента (SSE), экспорт, статический фронтенд."""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from datetime import datetime
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import compare as cmp
from . import db
from .agent import chat as case_chat
from .agent import llm
from .agent.engine import RUNNING, Investigation, run_investigation, start_in_background
from .config import DEMO_DIR, FRONTEND_DIR, settings
from .crypto.pipeline import CryptoPipeline
from .crypto.providers import detect_chain
from .forensics.parsers import ALLOWED_EXT
from .forensics.pipeline import ForensicsPipeline
from .shuffle import new_seed, shuffle_crypto, shuffle_forensics

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("app")

app = FastAPI(title="AI Forensic & Crypto Investigation Suite", version="0.1.0",
              telemetry={"tracing": False, "metrics": False, "logs": False})  # встроенная OTel-телеметрия FastAPI не нужна
db.init_db()

# Каталог демо-кейсов собирается автоматически: папка с case.json — кейс форензики, JSON с meta/txs — крипто-кейс.
# Порядок: базовый кейс первым, затем по алфавиту.
FORENSIC_DEMOS = {p.name: p for p in sorted(DEMO_DIR.iterdir(), key=lambda p: (p.name != "forensics_webserver", p.name))
                  if p.is_dir() and (p / "case.json").exists()}
CRYPTO_DEMOS = {p.stem: p for p in sorted(DEMO_DIR.glob("crypto_*.json"), key=lambda p: (p.stem != "crypto_p2p_scam", p.stem))}
CARD_FIELDS = ("tagline", "difficulty", "tags", "noise")
UPLOADS: dict[str, list[tuple[str, bytes]]] = {}  # загруженные файлы последних дел — для сравнения «ИИ против правил»


def _forensic_demo(demo: str, variant: int | None = None) -> tuple[list[tuple[str, bytes]], dict, dict | None]:
    """Файлы и метаданные демо-кейса; variant — номер перемешанного варианта (воспроизводим)."""
    base = FORENSIC_DEMOS.get(demo)
    if not base:
        raise HTTPException(404, "Неизвестный демо-кейс")
    meta = json.loads((base / "case.json").read_text(encoding="utf-8"))
    payload = [(f.name, f.read_bytes()) for f in sorted(base.iterdir()) if f.name != "case.json"]
    if variant:
        return shuffle_forensics(payload, meta, variant)
    return payload, meta, None


def _crypto_demo(demo: str | None, variant: int | None = None) -> tuple[Path | None, dict | None, dict, dict | None]:
    """(путь к набору, перемешанные данные | None, отображение старое→новое, сводка варианта)."""
    path = CRYPTO_DEMOS.get(demo or "crypto_p2p_scam")
    if variant and path:
        data, mapping, summary = shuffle_crypto(json.loads(path.read_text(encoding="utf-8")), variant)
        return path, data, mapping, summary
    return path, None, {}, None


def _new_id(prefix: str) -> str:
    return f"{prefix}-{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4].upper()}"


@app.get("/api/health")
def health():
    label = llm.provider_label()
    return {"status": "ok", "llm_available": bool(label), "model": label, "llm_cache": settings.llm_cache,
            "tronscan_key": bool(settings.tronscan_api_key), "etherscan_key": bool(settings.etherscan_api_key),
            "limits": {"max_upload_mb": settings.max_upload_mb, "max_hops": settings.max_hops, "max_nodes": settings.max_nodes}}


@app.get("/api/demos")
def demos():
    out = []
    for key, path in FORENSIC_DEMOS.items():
        meta = json.loads((path / "case.json").read_text(encoding="utf-8"))
        files = [{"name": f.name, "size": f.stat().st_size} for f in sorted(path.iterdir()) if f.name != "case.json"]
        out.append({"id": key, "mode": "forensics", **meta, "files": files})
    for key, path in CRYPTO_DEMOS.items():
        meta = json.loads(path.read_text(encoding="utf-8"))["meta"]
        out.append({"id": key, "mode": "crypto", "title": meta["title"], "description": meta["description"], "seed": meta["seed"],
                    "victim_tx": meta["victim_tx_example"], "chain": meta.get("chain", "tron"), "synthetic": True,
                    "victims": len(meta.get("victims", [])), **{k: meta[k] for k in CARD_FIELDS if k in meta}})
    return out


@app.get("/api/demos/{demo_id}/files/{name}", response_class=PlainTextResponse)
def demo_file(demo_id: str, name: str):
    base = FORENSIC_DEMOS.get(demo_id)
    if not base:
        raise HTTPException(404, "демо не найдено")
    p = (base / Path(name).name)
    if not p.exists():
        raise HTTPException(404, "файл не найден")
    return p.read_text(encoding="utf-8")[:200_000]


@app.post("/api/investigations/forensics")
async def start_forensics(files: list[UploadFile] | None = File(None), demo: str | None = Form(None),
                          use_llm: bool = Form(True), title: str | None = Form(None),
                          live_llm: bool = Form(False), shuffle: bool = Form(False)):
    meta: dict = {}
    payload: list[tuple[str, bytes]] = []
    variant, summary = None, None
    if demo:
        variant = new_seed() if shuffle else None
        payload, meta, summary = _forensic_demo(demo, variant)
    else:
        if not files:
            raise HTTPException(400, "Загрузите хотя бы один файл или выберите демо-кейс")
        limit = settings.max_upload_mb * 1024 * 1024
        total = 0
        for uf in files[: settings.max_files]:
            ext = Path(uf.filename or "").suffix.lower()
            if ext not in ALLOWED_EXT:
                raise HTTPException(400, f"Недопустимый тип файла: {uf.filename} (разрешены {', '.join(sorted(e for e in ALLOWED_EXT if e))})")
            data = await uf.read(limit + 1)
            total += len(data)
            if total > limit:
                raise HTTPException(413, f"Превышен лимит {settings.max_upload_mb} МБ")
            payload.append((uf.filename or "file.log", data))
        names = [n for n, _ in payload]
        auto = (f"Анализ загруженных артефактов: {names[0]}" if len(names) == 1
                else f"Анализ загруженных артефактов: {len(names)} файлов")
        meta = {"title": title or auto, "description": ""}
    cid = _new_id("DF")
    inputs = {"demo": demo, "files": [n for n, _ in payload], "use_llm": use_llm, "live_llm": live_llm and use_llm}
    if variant:
        inputs.update(variant=variant, variant_summary=summary)
    if not demo:
        UPLOADS[cid] = payload
        while len(UPLOADS) > 20:
            UPLOADS.pop(next(iter(UPLOADS)))
    inv = Investigation(cid, "forensics", meta.get("title", "Расследование"), inputs)
    start_in_background(inv, ForensicsPipeline(payload, meta))
    return {"case_id": cid, "variant": variant}


class CryptoRequest(BaseModel):
    target: str = Field(..., min_length=20, max_length=100)
    hops: int = Field(3, ge=1, le=6)
    min_amount: float = Field(0, ge=0)
    start: str | None = None
    end: str | None = None
    demo: str | None = None
    live: bool = True
    use_llm: bool = True
    live_llm: bool = False   # живой прогон: ответы модели не берутся из кэша
    shuffle: bool = False    # перемешанный вариант демо-набора (новые адреса, хэши, даты)
    title: str | None = None


@app.post("/api/investigations/crypto")
def start_crypto(req: CryptoRequest):
    kind = detect_chain(req.target)
    if kind == "unknown":
        raise HTTPException(400, "Ожидается адрес TRON (T…), EVM (0x…) или хэш транзакции (64 hex)")
    for d in (req.start, req.end):
        if d:
            try:
                datetime.fromisoformat(d)
            except ValueError:
                raise HTTPException(400, f"Некорректная дата: {d}")
    variant = new_seed() if (req.shuffle and req.demo) else None
    demo_path, data, mapping, summary = _crypto_demo(req.demo, variant)  # оффлайн-набор всегда подключён как фолбэк
    meta = (data or {}).get("meta") or (json.loads(demo_path.read_text(encoding="utf-8"))["meta"] if req.demo and demo_path else {})
    title = req.title or meta.get("title") or f"Трассировка {req.target[:10]}…"
    params = req.model_dump()
    params["hops"] = min(req.hops, settings.max_hops)
    params["live_llm"] = req.live_llm and req.use_llm
    params.pop("shuffle", None)
    if req.demo:
        params["description"] = meta.get("description", "")
    if variant:
        params.update(target=mapping.get(req.target.strip(), req.target), variant=variant, variant_summary=summary)
    cid = _new_id("CT")
    inv = Investigation(cid, "crypto", title, params)
    start_in_background(inv, CryptoPipeline(params, demo_path, data))
    return {"case_id": cid, "variant": variant}


def _case_payload(c: dict) -> list[tuple[str, bytes]]:
    inputs = (c.get("result") or {}).get("inputs") or c.get("input") or {}
    if inputs.get("demo"):
        return _forensic_demo(inputs["demo"], inputs.get("variant"))[0]
    if c["id"] in UPLOADS:
        return UPLOADS[c["id"]]
    raise HTTPException(409, "Исходные файлы дела недоступны (сервер перезапускался) — загрузите их заново")


@app.get("/api/cases/{case_id}/files/{name}", response_class=PlainTextResponse)
def case_file(case_id: str, name: str):
    """Сырые данные именно этого дела (для перемешанного варианта — с новыми адресами)."""
    c = _case(case_id)
    inputs = (c.get("result") or {}).get("inputs") or c.get("input") or {}
    if c["mode"] == "crypto":
        _, data, _, _ = _crypto_demo(inputs.get("demo"), inputs.get("variant"))
        if data is None:
            path = CRYPTO_DEMOS.get(inputs.get("demo") or "")
            if not path:
                raise HTTPException(404, "набор данных не найден")
            data = json.loads(path.read_text(encoding="utf-8"))
        return json.dumps(data.get("txs", [])[:500], ensure_ascii=False, indent=1)
    for n, b in _case_payload(c):
        if n == Path(name).name:
            return b.decode("utf-8", "replace")[:200_000]
    raise HTTPException(404, "файл не найден")


def _rules_baseline(c: dict) -> dict:
    """Тот же кейс без ИИ: те же входные данные (тот же перемешанный вариант), только экстракторы и правила."""
    res = c["result"]
    inputs = {**res["inputs"], "use_llm": False, "live_llm": False, "_fast": True}
    if c["mode"] == "forensics":
        payload = _case_payload(c)
        meta = _forensic_demo(inputs["demo"], inputs.get("variant"))[1] if inputs.get("demo") else {"title": res.get("title", ""), "description": ""}
        pipe = ForensicsPipeline(payload, meta)
    else:
        path, data, _, _ = _crypto_demo(inputs.get("demo"), inputs.get("variant"))
        pipe = CryptoPipeline(inputs, path, data)
    inv = Investigation(f"{c['id']}-RULES", c["mode"], res.get("title", ""), inputs)
    inv.persist = False
    run_investigation(inv, pipe)
    if inv.status != "done":
        raise HTTPException(500, "Прогон в режиме правил не завершился")
    return inv.snapshot()


@app.post("/api/cases/{case_id}/compare")
def compare_case(case_id: str):
    c = _case(case_id)
    if c["status"] == "running":
        raise HTTPException(409, "Дождитесь окончания расследования")
    res = c.get("result") or {}
    if res.get("comparison"):
        return res["comparison"]
    if not res.get("llm_used"):
        raise HTTPException(400, "Кейс выполнен без ИИ — сравнивать не с чем. Запустите его с включённым ИИ-агентом")
    comp = cmp.build(res, _rules_baseline(c))
    res["comparison"] = comp
    db.finish_case(case_id, c["status"], res)
    if case_id in RUNNING:
        RUNNING[case_id].result["comparison"] = comp
    return comp


@app.get("/api/cases")
def cases():
    return db.list_cases()


def _case(case_id: str) -> dict:
    inv = RUNNING.get(case_id)
    if inv and inv.status == "running":
        return {"id": case_id, "status": "running", "mode": inv.mode, "title": inv.title, "events": inv.events, "result": inv.snapshot()}
    c = db.get_case(case_id)
    if not c:
        raise HTTPException(404, "Кейс не найден")
    return c


@app.get("/api/cases/{case_id}")
def case(case_id: str):
    c = _case(case_id)
    return JSONResponse(json.loads(json.dumps(c, default=str, ensure_ascii=False)))


@app.get("/api/cases/{case_id}/events")
async def events(case_id: str, after: int = 0):
    """SSE-поток шагов агента. Переподключение продолжает с номера `after`."""

    async def gen():
        last = after
        idle = 0
        while True:
            inv = RUNNING.get(case_id)
            evs = inv.events if inv else (db.get_case(case_id) or {}).get("events", [])
            new = [e for e in evs if e["seq"] > last]
            for e in new:
                last = e["seq"]
                yield f"id: {e['seq']}\ndata: {json.dumps(e, ensure_ascii=False, default=str)}\n\n"
            done = any(e["type"] == "done" for e in new) or (inv is None and evs and evs[-1]["type"] == "done") or (inv and inv.status != "running" and not new)
            if done:
                yield "event: end\ndata: {}\n\n"
                return
            idle = 0 if new else idle + 1
            if idle and idle % 50 == 0:
                yield ": keep-alive\n\n"
            if idle > 3000:  # ~10 минут без событий
                return
            await asyncio.sleep(0.2)

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


class ChatRequest(BaseModel):
    question: str = Field(..., min_length=2, max_length=1000)


@app.post("/api/cases/{case_id}/chat")
def chat(case_id: str, req: ChatRequest):
    """Чат следователя с делом: ИИ отвечает, сам вызывая инструменты над уликами; ответ со ссылками F-xx / TC-xxx."""
    inv = RUNNING.get(case_id)
    if inv and inv.status == "running":
        raise HTTPException(409, "Расследование ещё идёт — дождитесь завершения")
    if not llm.available():
        raise HTTPException(503, "ИИ не настроен: добавьте GEMINI_API_KEY (бесплатно) или OLLAMA_MODEL в .env")
    try:
        out = case_chat.ask(case_id, inv, req.question.strip())
    except KeyError:
        raise HTTPException(404, "Кейс не найден")
    return JSONResponse(json.loads(json.dumps(out, default=str, ensure_ascii=False)))


@app.get("/api/cases/{case_id}/export.md", response_class=PlainTextResponse)
def export_md(case_id: str):
    c = _case(case_id)
    md = (c.get("result") or {}).get("report_md")
    if not md:
        raise HTTPException(409, "Отчёт ещё не сформирован")
    return PlainTextResponse(md, headers={"Content-Disposition": f'attachment; filename="{case_id}.md"'}, media_type="text/markdown; charset=utf-8")


@app.get("/api/cases/{case_id}/export.json")
def export_json(case_id: str):
    c = _case(case_id)
    body = json.dumps(c, ensure_ascii=False, indent=2, default=str)
    return PlainTextResponse(body, headers={"Content-Disposition": f'attachment; filename="{case_id}.json"'}, media_type="application/json; charset=utf-8")


# ------------------------------------------------------------------ frontend
@app.get("/")
def index():
    return FileResponse(FRONTEND_DIR / "index.html")


app.mount("/static", StaticFiles(directory=FRONTEND_DIR), name="static")
