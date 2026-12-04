"""Источники блокчейн-данных: Tronscan (USDT TRC-20), Etherscan V2 (USDT ERC-20) и оффлайн-датасет.
Каждый живой запрос кэшируется в SQLite; при недоступности API используется кэш (даже устаревший),
затем — предзагруженный оффлайн-набор. Так демо не падает без интернета."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from .. import db
from ..config import settings

UTC = timezone.utc
USDT_TRC20 = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
USDT_ERC20 = "0xdAC17F958D2ee523a2206206994597C13D831ec7"
TRON_ADDR = re.compile(r"^T[1-9A-HJ-NP-Za-km-z]{33}$")
EVM_ADDR = re.compile(r"^0x[0-9a-fA-F]{40}$")
TX_HASH = re.compile(r"^(0x)?[0-9a-fA-F]{64}$")
TRANSFER_TOPIC = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def detect_chain(value: str) -> str:
    v = value.strip()
    if TRON_ADDR.match(v):
        return "tron"
    if EVM_ADDR.match(v):
        return "evm"
    if TX_HASH.match(v):
        return "tron_tx" if not v.startswith("0x") else "evm_tx"
    return "unknown"


@dataclass
class Tx:
    hash: str
    frm: str
    to: str
    amount: float
    ts: datetime
    token: str = "USDT"
    chain: str = "tron"

    def to_dict(self) -> dict:
        return {"hash": self.hash, "from": self.frm, "to": self.to, "amount": round(self.amount, 6),
                "ts": self.ts.strftime("%Y-%m-%d %H:%M:%S"), "token": self.token, "chain": self.chain}


class ProviderError(RuntimeError):
    pass


def _tx_from_dict(d: dict) -> Tx:
    return Tx(d["hash"], d["from"], d["to"], float(d["amount"]),
              datetime.fromisoformat(d["ts"].replace(" ", "T")).replace(tzinfo=UTC), d.get("token", "USDT"), d.get("chain", "tron"))


class OfflineProvider:
    """Предзагруженный кейс (синтетический) — гарантирует работу демо без сети."""
    name = "offline"

    def __init__(self, path: Path | dict):
        data = path if isinstance(path, dict) else json.loads(path.read_text(encoding="utf-8"))  # dict — перемешанный вариант
        self.meta = data.get("meta", {})
        self.labels: dict[str, dict] = data.get("labels", {})
        self.txs = [_tx_from_dict(t) for t in data["txs"]]
        self.by_addr: dict[str, list[Tx]] = {}
        for t in self.txs:
            self.by_addr.setdefault(t.frm, []).append(t)
            self.by_addr.setdefault(t.to, []).append(t)

    def transfers(self, address: str, limit: int) -> list[Tx]:
        return sorted(self.by_addr.get(address, []), key=lambda t: t.ts)[:limit * 4]

    def label(self, address: str) -> dict:
        info = dict(self.labels.get(address, {}))
        info.setdefault("total_tx", len(self.by_addr.get(address, [])))
        return info

    def tx(self, h: str) -> list[Tx]:
        return [t for t in self.txs if t.hash.lower() == h.lower()]


class TronscanProvider:
    name = "tronscan"
    BASE = "https://apilist.tronscanapi.com/api"

    def _get(self, path: str, params: dict) -> Any:
        key = f"tronscan:{path}:{json.dumps(params, sort_keys=True)}"
        cached = db.cache_get(key, settings.cache_ttl_seconds)
        if cached is not None:
            return cached
        headers = {"TRON-PRO-API-KEY": settings.tronscan_api_key} if settings.tronscan_api_key else {}
        try:
            r = httpx.get(f"{self.BASE}/{path}", params=params, headers=headers, timeout=settings.chain_api_timeout)
            r.raise_for_status()
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            stale = db.cache_get(key)  # устаревший кэш лучше, чем ничего
            if stale is not None:
                return stale
            raise ProviderError(f"Tronscan недоступен: {e}") from e
        db.cache_put(key, data)
        return data

    @staticmethod
    def _tag(v: Any) -> str:
        if isinstance(v, dict):
            return next((str(x) for x in v.values() if isinstance(x, str) and x), "")
        return str(v or "")

    def transfers(self, address: str, limit: int) -> list[Tx]:
        data = self._get("token_trc20/transfers", {"limit": min(limit, 50), "start": 0, "sort": "-timestamp",
                                                   "relatedAddress": address, "contract_address": USDT_TRC20})
        self._last_total = data.get("total") or data.get("rangeTotal")
        out = []
        for t in data.get("token_transfers", []):
            dec = int((t.get("tokenInfo") or {}).get("tokenDecimal", 6))
            out.append(Tx(t["transaction_id"], t["from_address"], t["to_address"], int(t.get("quant", 0)) / 10 ** dec,
                          datetime.fromtimestamp(int(t["block_ts"]) / 1000, UTC)))
            for side in ("from", "to"):
                tag = self._tag(t.get(f"{side}_address_tag"))
                if tag:
                    db.cache_put(f"label:{t[f'{side}_address']}", {"label": tag, "type": _guess_type(tag), "source": "tronscan"})
        return out

    def label(self, address: str) -> dict:
        info = db.cache_get(f"label:{address}") or {}
        if "total_tx" not in info:
            try:
                d = self._get("token_trc20/transfers", {"limit": 1, "start": 0, "relatedAddress": address, "contract_address": USDT_TRC20})
                info["total_tx"] = int(d.get("total") or d.get("rangeTotal") or 0)
            except ProviderError:
                pass
        return info

    def tx(self, h: str) -> list[Tx]:
        d = self._get("transaction-info", {"hash": h})
        ts = datetime.fromtimestamp(int(d.get("timestamp", 0)) / 1000, UTC)
        out = []
        for t in d.get("trc20TransferInfo") or []:
            dec = int(t.get("decimals", 6))
            out.append(Tx(h, t["from_address"], t["to_address"], int(t.get("amount_str", 0)) / 10 ** dec, ts, t.get("symbol", "USDT")))
        return out


class EtherscanProvider:
    name = "etherscan"
    BASE = "https://api.etherscan.io/v2/api"

    def _get(self, params: dict) -> Any:
        if not settings.etherscan_api_key:
            raise ProviderError("Для EVM нужен ETHERSCAN_API_KEY в .env")
        key = f"etherscan:{json.dumps(params, sort_keys=True)}"
        cached = db.cache_get(key, settings.cache_ttl_seconds)
        if cached is not None:
            return cached
        try:
            r = httpx.get(self.BASE, params={**params, "chainid": 1, "apikey": settings.etherscan_api_key}, timeout=settings.chain_api_timeout)
            r.raise_for_status()
            data = r.json()
        except (httpx.HTTPError, ValueError) as e:
            stale = db.cache_get(key)
            if stale is not None:
                return stale
            raise ProviderError(f"Etherscan недоступен: {e}") from e
        if str(data.get("status")) == "0" and "No transactions" not in str(data.get("message")) and not isinstance(data.get("result"), list):
            raise ProviderError(f"Etherscan: {data.get('result') or data.get('message')}")
        db.cache_put(key, data)
        return data

    def transfers(self, address: str, limit: int) -> list[Tx]:
        d = self._get({"module": "account", "action": "tokentx", "address": address, "contractaddress": USDT_ERC20,
                       "page": 1, "offset": min(limit, 100), "sort": "desc"})
        out = []
        for t in d.get("result") or []:
            dec = int(t.get("tokenDecimal", 6))
            out.append(Tx(t["hash"], t["from"].lower(), t["to"].lower(), int(t["value"]) / 10 ** dec,
                          datetime.fromtimestamp(int(t["timeStamp"]), UTC), t.get("tokenSymbol", "USDT"), "evm"))
        return out

    def label(self, address: str) -> dict:
        return db.cache_get(f"label:{address}") or {}

    def tx(self, h: str) -> list[Tx]:
        d = self._get({"module": "proxy", "action": "eth_getTransactionReceipt", "txhash": h})
        rec = d.get("result") or {}
        out = []
        for lg in rec.get("logs", []):
            topics = lg.get("topics", [])
            if len(topics) == 3 and topics[0].lower() == TRANSFER_TOPIC:
                dec = 6 if lg["address"].lower() == USDT_ERC20.lower() else 18
                out.append(Tx(h, "0x" + topics[1][-40:], "0x" + topics[2][-40:], int(lg["data"], 16) / 10 ** dec,
                              datetime.now(UTC), "USDT" if dec == 6 else "TOKEN", "evm"))
        return out


def _guess_type(tag: str) -> str:
    t = tag.lower()
    if any(x in t for x in ("binance", "okx", "huobi", "htx", "bybit", "kucoin", "exchange", "биржа", "gate", "mexc", "bitget")):
        return "exchange"
    if any(x in t for x in ("mixer", "tornado", "миксер")):
        return "mixer"
    if "bridge" in t or "мост" in t:
        return "bridge"
    return "service"


class ChainedProvider:
    """live → (stale cache внутри live) → offline. Фиксирует, откуда пришли данные."""

    def __init__(self, live, offline: OfflineProvider | None):
        self.live, self.offline = live, offline
        self.sources: dict[str, str] = {}
        self.errors: list[str] = []

    @property
    def name(self) -> str:
        if self.live and self.offline:
            return f"{self.live.name} (живой API) → кэш SQLite → оффлайн-набор"
        if self.live:
            return f"{self.live.name} (живой API) → кэш SQLite"
        return "оффлайн-набор (предзагруженный кейс)"

    def transfers(self, address: str, limit: int) -> list[Tx]:
        if self.live:
            try:
                out = self.live.transfers(address, limit)
                self.sources[address] = self.live.name
                return out
            except ProviderError as e:
                self.errors.append(str(e))
        if self.offline:
            self.sources[address] = "offline"
            return self.offline.transfers(address, limit)
        raise ProviderError(self.errors[-1] if self.errors else "нет источника данных")

    def label(self, address: str) -> dict:
        if self.offline and address in self.offline.labels:
            return self.offline.label(address)
        if self.live:
            try:
                return self.live.label(address)
            except ProviderError:
                pass
        return self.offline.label(address) if self.offline else {}

    def tx(self, h: str) -> list[Tx]:
        if self.offline:
            found = self.offline.tx(h)
            if found:
                return found
        if self.live:
            return self.live.tx(h)
        return []
