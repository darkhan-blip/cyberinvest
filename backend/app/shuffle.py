"""«Перемешать кейс»: свежий вариант демо-данных, которых модель и кэш ответов никогда не видели.

Сценарий атаки сохраняется, меняются все идентификаторы — согласованно во всех файлах:
  * Режим 1: IP-адреса (внешние — внутри документационных сетей RFC 5737, внутренние — в той же частной сети
    с сохранением деления на подсети), имя узла; опубликованные диапазоны (Googlebot) не трогаем — их проверка
    опирается на реальные сети;
  * Режим 2: адреса кошельков и хэши транзакций (с сохранением «похожести» адресов address poisoning),
    даты сдвигаются на целое число суток — часы операций (и часовой пояс оператора) не меняются.

Вариант детерминирован по номеру (seed): его можно воспроизвести для сравнения «ИИ против правил».
"""
from __future__ import annotations

import random
import re
from datetime import datetime, timedelta
from typing import Any

IP_RE = re.compile(r"(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])")
DOC_NETS = ("192.0.2", "198.51.100", "203.0.113")
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
HOST_PREFIXES = ("srv", "app", "fin", "ops", "erp", "db", "gw", "dev", "ci", "hr")


class _IPMap:
    def __init__(self, rng: random.Random):
        self.rng = rng
        self.map: dict[str, str] = {}
        self.subnets: dict[tuple, tuple] = {}
        self.used: set[str] = set()

    def _doc(self) -> str:
        while True:
            ip = f"{self.rng.choice(DOC_NETS)}.{self.rng.randint(2, 254)}"
            if ip not in self.used:
                return ip

    def _subnet(self, key: tuple, make) -> tuple:
        if key not in self.subnets:
            taken = set(self.subnets.values())
            while (new := make()) in taken:
                pass
            self.subnets[key] = new
        return self.subnets[key]

    def __call__(self, m: re.Match) -> str:
        ip = m.group(0)
        if ip in self.map:
            return self.map[ip]
        o = [int(x) for x in m.groups()]
        if any(x > 255 for x in o):
            return ip
        new = None
        if ".".join(map(str, o[:3])) in DOC_NETS:
            new = self._doc()
        elif o[0] == 10:  # 10.a.b.c → 10.a'.b'.c, подсеть /24 переносится целиком
            a, b = self._subnet((10, o[1], o[2]), lambda: (self.rng.randint(1, 250), self.rng.randint(0, 250)))
            new = f"10.{a}.{b}.{o[3]}"
        elif o[0] == 192 and o[1] == 168:
            (b,) = self._subnet((192, 168, o[2]), lambda: (self.rng.randint(0, 250),))
            new = f"192.168.{b}.{o[3]}"
        elif o[0] == 172 and 16 <= o[1] <= 31:
            a, b = self._subnet((172, o[1], o[2]), lambda: (self.rng.randint(16, 31), self.rng.randint(0, 250)))
            new = f"172.{a}.{b}.{o[3]}"
        if new is None:  # публичные сети (например, Googlebot) и служебные адреса — без изменений
            return ip
        self.map[ip] = new
        self.used.add(new)
        return new


def shuffle_forensics(payload: list[tuple[str, bytes]], meta: dict, seed: int) -> tuple[list[tuple[str, bytes]], dict, dict]:
    """Возвращает (новые файлы, новые метаданные кейса, сводку изменений)."""
    rng = random.Random(seed)
    ipmap = _IPMap(rng)
    host = meta.get("host")
    new_host = f"{rng.choice(HOST_PREFIXES)}-{rng.randint(2, 39):02d}" if host else None
    host_re = re.compile(rf"(?<![\w-]){re.escape(host)}(?![\w-])") if host else None

    def tr(text: str) -> str:
        text = IP_RE.sub(ipmap, text)
        return host_re.sub(new_host, text) if host_re else text

    out = []
    for name, data in payload:
        try:
            out.append((name, tr(data.decode("utf-8")).encode("utf-8")))
        except UnicodeDecodeError:
            out.append((name, data))
    new_meta = {k: (tr(v) if isinstance(v, str) else v) for k, v in meta.items()}
    new_meta["variant"] = seed
    summary = {"seed": seed, "ip_changed": len(ipmap.map), "host": [host, new_host] if host else None,
               "examples": [[a, b] for a, b in list(ipmap.map.items())[:6]]}
    return out, new_meta, summary


# ------------------------------------------------------------------ Режим 2
def _rand(rng: random.Random, alphabet: str, n: int) -> str:
    return "".join(rng.choice(alphabet) for _ in range(n))


def _new_addr(rng: random.Random, old: str, prefix: str | None = None, suffix: str | None = None) -> str:
    if old.startswith("0x"):
        body = _rand(rng, "0123456789abcdef", 40)
        new = "0x" + body
        pre_len = 4  # «0x» + 2 символа: как сравнивает правило address poisoning (первые/последние 4 символа)
    else:
        new = "T" + _rand(rng, B58, len(old) - 1)
        pre_len = 4
    if prefix:
        new = prefix + new[pre_len:]
    if suffix:
        new = new[:-4] + suffix
    return new


def _is_addr(s: str) -> bool:
    return bool(re.fullmatch(r"0x[0-9a-fA-F]{40}|T[1-9A-HJ-NP-Za-km-z]{33}", s))


def _is_hash(s: str) -> bool:
    return bool(re.fullmatch(r"(0x)?[0-9a-fA-F]{64}", s))


def shuffle_crypto(data: dict, seed: int) -> tuple[dict, dict, dict]:
    """Возвращает (новый набор данных, отображение старое→новое, сводку изменений)."""
    rng = random.Random(seed)
    found: list[str] = []

    def collect(x: Any) -> None:
        if isinstance(x, str):
            if (_is_addr(x) or _is_hash(x)) and x not in found:
                found.append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                collect(k)
                collect(v)
        elif isinstance(x, list):
            for v in x:
                collect(v)

    collect(data)
    addrs = [a for a in found if _is_addr(a)]
    mapping: dict[str, str] = {}
    # адреса, совпадающие по первым и последним 4 символам (poisoning), получают общие новые префикс/суффикс
    groups: dict[tuple, list[str]] = {}
    for a in addrs:
        groups.setdefault((a[:4].lower(), a[-4:].lower()), []).append(a)
    for members in groups.values():
        first = _new_addr(rng, members[0])
        mapping[members[0]] = first
        for m in members[1:]:
            mapping[m] = _new_addr(rng, m, prefix=first[:4], suffix=first[-4:])
    for h in (x for x in found if _is_hash(x)):
        mapping[h] = ("0x" if h.startswith("0x") else "") + _rand(rng, "0123456789abcdef", 64)

    shift = timedelta(days=rng.choice([d for d in range(-24, 25) if abs(d) >= 3]))
    ts_re = re.compile(r"^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}$")
    long_re = re.compile("|".join(sorted((re.escape(k) for k in mapping), key=len, reverse=True))) if mapping else None

    def tr(x: Any, key: str = "") -> Any:
        if isinstance(x, str):
            if x in mapping:
                return mapping[x]
            if key in ("ts", "first_ts", "last_ts") and ts_re.match(x):
                return (datetime.fromisoformat(x.replace("T", " ")) + shift).strftime("%Y-%m-%d %H:%M:%S")
            if len(x) > 60:  # описания и подписи: полные адреса и даты вида 20.11.2026
                if long_re:
                    x = long_re.sub(lambda m: mapping[m.group(0)], x)
                x = re.sub(r"\b(\d{2})\.(\d{2})\.(\d{4})\b",
                           lambda m: (datetime(int(m.group(3)), int(m.group(2)), int(m.group(1))) + shift).strftime("%d.%m.%Y"), x)
            return x
        if isinstance(x, dict):
            return {tr(k): tr(v, k) for k, v in x.items()}
        if isinstance(x, list):
            return [tr(v, key) for v in x]
        return x

    out = tr(data)
    out.setdefault("meta", {})["variant"] = seed
    summary = {"seed": seed, "addresses_changed": len(addrs), "hashes_changed": len(found) - len(addrs),
               "days_shift": shift.days, "examples": [[a, mapping[a]] for a in addrs[:4]]}
    return out, mapping, summary


def new_seed() -> int:
    return random.SystemRandom().randint(1000, 9999)


__all__ = ["shuffle_forensics", "shuffle_crypto", "new_seed"]
