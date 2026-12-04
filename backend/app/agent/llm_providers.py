"""Провайдер-независимый LLM-слой: Gemini (бесплатный тариф AI Studio), Ollama / любой OpenAI-совместимый
сервер (Groq, OpenRouter, LM Studio) и Claude.

Единый интерфейс для агентного цикла:
    conv = Conversation(provider, system, tools)
    turn = conv.send(user_text="…")            # модель отвечает текстом и/или вызовами инструментов
    turn = conv.send(tool_results=[(call, {...})])

Каждый провайдер хранит историю в своём нативном формате (у Gemini это важно: подписи рассуждений
thoughtSignature нужно возвращать модели как есть). Ответы модели кэшируются в SQLite по хэшу запроса —
повторный прогон того же демо воспроизводит рассуждения агента без расхода бесплатной квоты и без сети.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

import httpx

from .. import db
from ..config import settings

log = logging.getLogger("llm")


class LLMError(Exception):
    """Ошибка LLM, после которой агент переходит на детерминированные правила."""


@dataclass
class ToolCall:
    id: str
    name: str
    args: dict


@dataclass
class Turn:
    text: str = ""
    calls: list[ToolCall] = field(default_factory=list)
    model: str = ""
    cached: bool = False
    tokens_in: int = 0
    tokens_out: int = 0
    finish: str = ""
    key: int = 0                                         # номер ключа из пула, которым получен ответ
    ms: int = 0                                          # время HTTP-ответа модели
    retries: list[str] = field(default_factory=list)     # отказы API до успешного ответа (429, 404, 503…)


@dataclass
class ToolSpec:
    name: str
    description: str
    parameters: dict  # JSON Schema (object)


# ======================================================================== cache
def _cache_key(kind: str, payload: Any) -> str:
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, default=str)
    return f"llm:{kind}:" + hashlib.sha256(raw.encode()).hexdigest()


def _cache_get(key: str):
    if not settings.llm_cache:
        return None
    try:
        return db.cache_get(key, max_age=10 * 365 * 86400)
    except Exception:  # noqa: BLE001
        return None


def _cache_put(key: str, value: Any) -> None:
    if not settings.llm_cache:
        return
    try:
        db.cache_put(key, value)
    except Exception:  # noqa: BLE001
        pass


# ======================================================================= Gemini
class GeminiProvider:
    """Google Gemini через REST (generativelanguage.googleapis.com). Бесплатный ключ: aistudio.google.com.

    Пул ключей: запросы распределяются по ключам по кругу (лимиты бесплатного тарифа считаются на ключ),
    при 429 ключ «остывает» до retryDelay (до конца суток при исчерпанной дневной квоте), и запрос мгновенно
    уходит на следующий ключ той же модели. На более слабую модель переходим, только когда остыли все ключи.
    Подписи рассуждений (thoughtSignature) от ключа не зависят — проверено: диалог можно продолжать другим ключом."""

    name = "gemini"
    BASE = "https://generativelanguage.googleapis.com/v1beta"

    def __init__(self, api_keys: list[str] | str, models: list[str]):
        self.keys = [api_keys] if isinstance(api_keys, str) else list(api_keys)
        self.models = models
        self.active = models[0]
        self._rr = 0
        self._cool: dict[tuple[int, str], float] = {}   # (ключ, модель) → до какого времени лимит
        self._mcool: dict[str, float] = {}               # модель перегружена (503/таймаут) → короткий перерыв
        self._lock = threading.Lock()

    @property
    def label(self) -> str:
        return f"Gemini · {self.active}" + (f" · ключей {len(self.keys)}" if len(self.keys) > 1 else "")

    # --- история в нативном формате
    def user(self, text: str) -> dict:
        return {"role": "user", "parts": [{"text": text}]}

    def tool_results(self, results: list[tuple[ToolCall, dict]]) -> list[dict]:
        parts = [{"functionResponse": {"name": c.name, "id": c.id, "response": {"result": r}}} for c, r in results]
        return [{"role": "user", "parts": parts}]

    def _body(self, system: str, history: list[dict], tools: list[ToolSpec] | None, schema: dict | None, model: str,
              thinking: str | None = None) -> dict:
        body: dict[str, Any] = {"systemInstruction": {"parts": [{"text": system}]}, "contents": history,
                                "generationConfig": {"temperature": settings.llm_temperature}}
        if model.startswith("gemini-3"):
            body["generationConfig"]["thinkingConfig"] = {"thinkingLevel": thinking or settings.gemini_thinking}
        if tools:
            body["tools"] = [{"functionDeclarations": [
                {"name": t.name, "description": t.description, "parametersJsonSchema": t.parameters} for t in tools]}]
        if schema:
            body["generationConfig"]["responseMimeType"] = "application/json"
            body["generationConfig"]["responseJsonSchema"] = schema
        return body

    @staticmethod
    def _for_model(history: list[dict], model: str) -> list[dict]:
        """История для конкретной модели. Каждый ход модели помечен «_m» (кто его сгенерировал); подписи
        рассуждений чужой модели невалидны — заменяем на служебную. Служебную метку в API не отправляем."""
        out = []
        for c in history:
            if "_m" not in c:
                out.append(c)
                continue
            parts = c.get("parts", [])
            if c["_m"] != model:
                parts = [{**p, "thoughtSignature": "skip_thought_signature_validator"} if "thoughtSignature" in p else p
                         for p in parts]
            out.append({"role": c.get("role", "model"), "parts": parts})
        return out

    def _key_order(self, model: str) -> list[int]:
        """Ключи по кругу, начиная со следующего; остывшие для этой модели — пропускаем."""
        with self._lock:
            start = self._rr
            self._rr = (self._rr + 1) % len(self.keys)
        now = time.time()
        idx = [(start + i) % len(self.keys) for i in range(len(self.keys))]
        return [i for i in idx if self._cool.get((i, model), 0) <= now]

    def generate(self, system: str, history: list[dict], tools: list[ToolSpec] | None = None,
                 schema: dict | None = None, thinking: str | None = None) -> tuple[dict, Turn]:
        errors = []
        best = self.models[0]
        best_fail = ""
        for attempt in range(3):
            # попытка 0 — только лучшая модель; затем лучшая и запасные (перегруженную на время пропускаем)
            now = time.time()
            order = [best] if attempt == 0 else ([m for m in self.models if self._mcool.get(m, 0) <= now] or list(self.models))
            for model in order:
                body = self._body(system, self._for_model(history, model), tools, schema, model, thinking)
                for ki in self._key_order(model):
                    t_req = time.time()
                    try:
                        r = httpx.post(f"{self.BASE}/models/{model}:generateContent", headers={"x-goog-api-key": self.keys[ki]},
                                       json=body, timeout=settings.llm_timeout)
                    except httpx.HTTPError as e:
                        errors.append(f"{model}: {type(e).__name__}")
                        best_fail = best_fail or ("timeout" if model == best else "")
                        self._mcool[model] = time.time() + 30
                        break  # модель перегружена/зависла — другим ключом не лечится, берём следующую модель
                    if r.status_code == 200:
                        data = r.json()
                        cand = (data.get("candidates") or [{}])[0]
                        content = cand.get("content") or {"role": "model", "parts": []}
                        content.setdefault("role", "model")
                        content.setdefault("parts", [])
                        content["_m"] = model
                        self.active = model
                        turn = Turn(model=model, finish=cand.get("finishReason", ""),
                                    tokens_in=data.get("usageMetadata", {}).get("promptTokenCount", 0),
                                    tokens_out=data.get("usageMetadata", {}).get("candidatesTokenCount", 0),
                                    key=ki + 1, ms=int((time.time() - t_req) * 1000), retries=list(errors))
                        for p in content["parts"]:
                            if p.get("thought"):
                                continue
                            if "text" in p:
                                turn.text += p["text"]
                            if "functionCall" in p:
                                fc = p["functionCall"]
                                turn.calls.append(ToolCall(fc.get("id") or f"c{uuid.uuid4().hex[:8]}", fc["name"], fc.get("args") or {}))
                        if turn.finish in ("SAFETY", "PROHIBITED_CONTENT", "BLOCKLIST") and not turn.text and not turn.calls:
                            errors.append(f"{model}: ответ заблокирован фильтром ({turn.finish})")
                            break
                        return content, turn
                    msg = _gemini_error(r)
                    errors.append(f"{model}#{ki + 1}: HTTP {r.status_code} {msg[:120]}")
                    if model == best and r.status_code in (429, 503):
                        best_fail = str(r.status_code)
                    if r.status_code in (400, 401, 403) and "API key" in msg:
                        self._cool[(ki, model)] = time.time() + 86400  # ключ недействителен — исключаем из пула
                        if len(self.keys) == 1:
                            raise LLMError(f"ключ Gemini отклонён: {msg}")
                        continue
                    if r.status_code == 429:
                        m = re.search(r'"retryDelay":\s*"(\d+)', r.text)
                        per_day = "PerDay" in r.text or "per day" in r.text.lower()
                        self._cool[(ki, model)] = time.time() + (3600 if per_day else (int(m.group(1)) if m else 10))
                        continue  # мгновенно пробуем следующий ключ
                    if r.status_code == 402:  # у проекта ключа кончились предоплаченные кредиты — ключ выбывает для всех моделей
                        for m in self.models:
                            self._cool[(ki, m)] = time.time() + 86400
                        continue
                    if r.status_code == 404:  # модель недоступна этому ключу (у новых проектов часть моделей закрыта)
                        self._cool[(ki, model)] = time.time() + 86400
                        continue
                    if r.status_code >= 500:
                        self._mcool[model] = time.time() + 20
                    break  # 5xx — следующая модель
            if attempt == 0:
                # лучшая модель не ответила из-за нагрузки (503) или поминутного лимита (429): коротко ждём её,
                # и только потом спускаемся на запасную — слабая модель заметно хуже оценивает улики
                wait = self._best_wait(best) if best_fail in ("429", "503") else None
                if wait is not None:
                    time.sleep(wait)
                    self._mcool.pop(best, None)
                continue
            # все ключи и модели остыли: однократно ждём, если ближайший лимит короткий (лимит запросов в минуту)
            soonest = min((t for t in self._cool.values() if t > time.time()), default=None)
            if attempt == 1 and soonest and soonest - time.time() <= settings.llm_max_wait:
                time.sleep(max(0.5, soonest - time.time()) + 0.5)
                continue
            break
        raise LLMError("; ".join(errors[-4:]) or "нет ответа")


def _gemini_best_wait(self, best: str) -> float | None:
    """Сколько ждать лучшую модель (None — не ждать: ключи выбыли надолго)."""
    now = time.time()
    free = min(self._cool.get((i, best), 0) for i in range(len(self.keys)))
    w = max(free - now, 0.0)
    if self._mcool.get(best, 0) > now:
        w = max(w, 3.0)  # «модель перегружена» обычно проходит за секунды
    return None if w > min(settings.llm_max_wait, 15) else w + 0.3


GeminiProvider._best_wait = _gemini_best_wait


def _gemini_error(r: httpx.Response) -> str:
    try:
        return r.json().get("error", {}).get("message", "")[:180]
    except Exception:  # noqa: BLE001
        return r.text[:180]


# ============================================================ OpenAI-совместимые
class OpenAICompatProvider:
    """Ollama (локально, бесплатно, данные не покидают сеть), Groq, OpenRouter, LM Studio, vLLM."""

    name = "openai_compat"

    def __init__(self, base_url: str, model: str, api_key: str = ""):
        self.base = base_url.rstrip("/")
        self.model = model
        self.key = api_key

    @property
    def label(self) -> str:
        host = re.sub(r"^https?://", "", self.base).split("/")[0]
        return f"{self.model} @ {host}"

    def user(self, text: str) -> dict:
        return {"role": "user", "content": text}

    def tool_results(self, results: list[tuple[ToolCall, dict]]) -> list[dict]:
        return [{"role": "tool", "tool_call_id": c.id, "content": json.dumps(r, ensure_ascii=False, default=str)} for c, r in results]

    def generate(self, system: str, history: list[dict], tools: list[ToolSpec] | None = None,
                 schema: dict | None = None, thinking: str | None = None) -> tuple[dict, Turn]:
        body: dict[str, Any] = {"model": self.model, "messages": [{"role": "system", "content": system}] + history,
                                "temperature": settings.llm_temperature}
        if tools:
            body["tools"] = [{"type": "function", "function": {"name": t.name, "description": t.description, "parameters": t.parameters}}
                             for t in tools]
        if schema:
            body["response_format"] = {"type": "json_schema", "json_schema": {"name": "result", "schema": schema}}
        headers = {"Authorization": f"Bearer {self.key}"} if self.key else {}
        t_req = time.time()
        try:
            r = httpx.post(f"{self.base}/chat/completions", json=body, headers=headers, timeout=settings.llm_timeout)
            if r.status_code == 400 and schema:  # сервер не умеет json_schema — просим просто JSON
                body["response_format"] = {"type": "json_object"}
                body["messages"][0]["content"] += "\nОтвечай только JSON по схеме: " + json.dumps(schema, ensure_ascii=False)
                r = httpx.post(f"{self.base}/chat/completions", json=body, headers=headers, timeout=settings.llm_timeout)
        except httpx.HTTPError as e:
            raise LLMError(f"{self.label}: {type(e).__name__}") from e
        if r.status_code != 200:
            raise LLMError(f"{self.label}: HTTP {r.status_code} {r.text[:160]}")
        data = r.json()
        msg = data["choices"][0]["message"]
        turn = Turn(text=msg.get("content") or "", model=data.get("model", self.model),
                    finish=data["choices"][0].get("finish_reason", ""),
                    tokens_in=(data.get("usage") or {}).get("prompt_tokens", 0),
                    tokens_out=(data.get("usage") or {}).get("completion_tokens", 0), ms=int((time.time() - t_req) * 1000))
        for tc in msg.get("tool_calls") or []:
            args = tc["function"].get("arguments") or "{}"
            try:
                args = json.loads(args) if isinstance(args, str) else args
            except json.JSONDecodeError:
                args = {}
            turn.calls.append(ToolCall(tc.get("id") or f"c{uuid.uuid4().hex[:8]}", tc["function"]["name"], args))
        native = {"role": "assistant", "content": msg.get("content") or ""}
        if msg.get("tool_calls"):
            native["tool_calls"] = msg["tool_calls"]
        return native, turn


# ======================================================================= Claude
class AnthropicProvider:
    name = "anthropic"

    def __init__(self, model: str):
        import anthropic  # noqa: PLC0415

        self.model = model
        self.client = anthropic.Anthropic(timeout=settings.llm_timeout, max_retries=1)
        self.sdk = anthropic

    @property
    def label(self) -> str:
        return f"Claude · {self.model}"

    def user(self, text: str) -> dict:
        return {"role": "user", "content": text}

    def tool_results(self, results: list[tuple[ToolCall, dict]]) -> list[dict]:
        return [{"role": "user", "content": [{"type": "tool_result", "tool_use_id": c.id,
                                              "content": json.dumps(r, ensure_ascii=False, default=str)} for c, r in results]}]

    def generate(self, system: str, history: list[dict], tools: list[ToolSpec] | None = None,
                 schema: dict | None = None, thinking: str | None = None) -> tuple[dict, Turn]:
        kw: dict[str, Any] = {"model": self.model, "max_tokens": 6000, "system": system, "messages": history}
        cfg: dict[str, Any] = {"effort": settings.llm_effort}
        if schema:
            cfg["format"] = {"type": "json_schema", "schema": schema}
        kw["output_config"] = cfg
        if tools:
            kw["tools"] = [{"name": t.name, "description": t.description, "input_schema": t.parameters} for t in tools]
        t_req = time.time()
        try:
            resp = self.client.messages.create(**kw)
        except self.sdk.APIError as e:
            raise LLMError(f"Claude: {type(e).__name__}") from e
        if resp.stop_reason == "refusal":
            raise LLMError("Claude отказался отвечать")
        turn = Turn(model=resp.model, finish=resp.stop_reason or "", tokens_in=resp.usage.input_tokens, tokens_out=resp.usage.output_tokens,
                    ms=int((time.time() - t_req) * 1000))
        blocks = []
        for b in resp.content:
            if b.type == "text":
                turn.text += b.text
                blocks.append({"type": "text", "text": b.text})
            elif b.type == "tool_use":
                turn.calls.append(ToolCall(b.id, b.name, dict(b.input)))
                blocks.append({"type": "tool_use", "id": b.id, "name": b.name, "input": dict(b.input)})
        return {"role": "assistant", "content": blocks}, turn


# ==================================================================== registry
_provider_cache: dict[str, Any] = {}


def gemini_keys() -> list[str]:
    """GEMINI_API_KEY + GEMINI_API_KEYS (через запятую), без повторов."""
    raw = [os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY") or ""] + (os.getenv("GEMINI_API_KEYS") or "").split(",")
    out: list[str] = []
    for k in (x.strip() for x in raw):
        if k and k not in out:
            out.append(k)
    return out


def get_provider():
    """Выбор провайдера по .env. Возвращает None, если ИИ недоступен (тогда работают правила)."""
    if not settings.llm_enabled:
        return None
    choice = (os.getenv("LLM_PROVIDER") or "auto").strip().lower()
    gem_keys = gemini_keys()
    gem_key = gem_keys[0] if gem_keys else None
    if choice == "auto":
        if gem_key:
            choice = "gemini"
        elif os.getenv("ANTHROPIC_API_KEY"):
            choice = "anthropic"
        elif os.getenv("OPENAI_COMPAT_BASE_URL") or os.getenv("OLLAMA_MODEL"):
            choice = "openai_compat"
        else:
            return None
    key = f"{choice}"
    if key in _provider_cache:
        return _provider_cache[key]
    prov = None
    if choice == "gemini" and gem_key:
        models = [m.strip() for m in (os.getenv("GEMINI_MODEL") or "").split(",") if m.strip()] or settings.gemini_models
        prov = GeminiProvider(gem_keys, models)
    elif choice in ("ollama", "openai_compat"):
        base = os.getenv("OPENAI_COMPAT_BASE_URL") or "http://localhost:11434/v1"
        prov = OpenAICompatProvider(base, os.getenv("OPENAI_COMPAT_MODEL") or os.getenv("OLLAMA_MODEL") or "qwen2.5:7b-instruct",
                                    os.getenv("OPENAI_COMPAT_API_KEY", ""))
    elif choice == "anthropic" and os.getenv("ANTHROPIC_API_KEY"):
        try:
            prov = AnthropicProvider(settings.anthropic_model)
        except Exception:  # noqa: BLE001
            prov = None
    if prov:
        _provider_cache[key] = prov
    return prov


def _clip(s: str, n: int) -> str:
    return s if len(s) <= n else s[:n] + f"… [ещё {len(s) - n} симв.]"


class Conversation:
    """Диалог с моделью в нативном формате провайдера + кэш ответов.

    Каждое обращение к модели записывается в records («чёрный ящик»): что модель получила (задача или результаты
    инструментов), что ответила (текст и вызовы функций — как вернул API), модель, ключ, время, токены, кэш.
    use_cache=False — «живой прогон»: кэш не читается и не перезаписывается, все запросы идут к модели."""

    def __init__(self, provider, system: str, tools: list[ToolSpec] | None = None, thinking: str | None = None,
                 use_cache: bool = True):
        self.p = provider
        self.use_cache = use_cache
        self.records: list[dict] = []
        self.thinking = thinking  # None — уровень рассуждений по умолчанию; "minimal" — быстрее для простых задач
        self.system = system
        self.tools = tools
        self.history: list[dict] = []
        self.tokens_in = 0
        self.tokens_out = 0
        self.calls = 0
        self.cached_calls = 0

    def send(self, user_text: str | None = None, tool_results: list[tuple[ToolCall, dict]] | None = None,
             schema: dict | None = None) -> Turn:
        if user_text is not None:
            self.history.append(self.p.user(user_text))
        if tool_results:
            self.history += self.p.tool_results(tool_results)
        sent = ([{"kind": "task", "text": _clip(user_text, 8000)}] if user_text is not None else []) + [
            {"kind": "tool_result", "name": c.name, "id": c.id, "result": _clip(json.dumps(r, ensure_ascii=False, default=str), 3000)}
            for c, r in (tool_results or [])]
        rec: dict[str, Any] = {"n": self.calls + 1, "request": sent, "context_chars": len(json.dumps(self.history, ensure_ascii=False, default=str))}
        if not self.records:  # первый запрос сессии: системная инструкция и набор инструментов
            rec["system"] = _clip(self.system, 8000)
            rec["tools"] = [t.name for t in (self.tools or [])]
            if schema:
                rec["schema"] = list(schema.get("properties", {}))
        self.records.append(rec)
        key = _cache_key(self.p.name, {"system": self.system, "history": self.history, "schema": schema,
                                        **({"thinking": self.thinking} if self.thinking else {}),
                                        "tools": [t.name + json.dumps(t.parameters, sort_keys=True) for t in (self.tools or [])]})
        hit = _cache_get(key) if self.use_cache else None
        if hit:
            native, t = hit["native"], hit["turn"]
            turn = Turn(text=t["text"], calls=[ToolCall(**c) for c in t["calls"]], model=t["model"], cached=True)
            self.cached_calls += 1
        else:
            try:
                native, turn = self.p.generate(self.system, self.history, self.tools, schema, thinking=self.thinking)
            except Exception as e:
                rec["error"] = str(e)[:400]
                raise
            if self.use_cache:
                _cache_put(key, {"native": native, "turn": {"text": turn.text, "model": turn.model,
                                                            "calls": [c.__dict__ for c in turn.calls]}})
            self.tokens_in += turn.tokens_in
            self.tokens_out += turn.tokens_out
        self.calls += 1
        rec.update(model=turn.model, cached=turn.cached, ms=turn.ms, key=turn.key, retries=turn.retries[-4:],
                   tokens_in=turn.tokens_in, tokens_out=turn.tokens_out, finish=turn.finish,
                   response={"text": _clip(turn.text, 6000),
                             "function_calls": [{"name": c.name, "args": c.args} for c in turn.calls]})
        if native.get("parts") != [] and native.get("content", "x") not in ("", []) or native.get("tool_calls"):
            self.history.append(native)  # пустые ответы модели в историю не кладём (Gemini их отвергает)
        return turn


def emit_llm_calls(inv, role: str, conv: "Conversation", start: int = 0) -> int:
    """Публикует в ленту дела записи обращений к модели (начиная с start). Возвращает новый start."""
    for rec in conv.records[start:]:
        if rec.get("error"):
            msg = f"{role}: запрос к модели не удался — {rec['error'][:160]}"
            level = "warning"
        elif rec.get("cached"):
            msg = f"{role}: ответ модели {rec.get('model', '')} воспроизведён из кэша (запрос №{rec['n']})"
            level = "info"
        else:
            prov = getattr(conv.p, "name", "")
            who = {"gemini": "Gemini", "anthropic": "Claude", "openai_compat": "LLM"}.get(prov, prov)
            msg = (f"{role}: {who} {rec.get('model', '')}" + (f" · ключ №{rec['key']}" if rec.get("key") else "")
                   + f" · {rec.get('ms', 0) / 1000:.1f} с · {rec.get('tokens_in', 0)}→{rec.get('tokens_out', 0)} токенов")
            if rec.get("retries"):
                msg += f" · до этого отказов API: {len(rec['retries'])}"
            level = "info"
        inv.emit("llm_call", msg, {"role": role, **rec}, level=level)
    return len(conv.records)


def parse_json(text: str) -> dict:
    """JSON из ответа модели (снимает ```-обёртку, если модель её добавила)."""
    t = text.strip()
    if t.startswith("```"):
        t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t)
    return json.loads(t)
