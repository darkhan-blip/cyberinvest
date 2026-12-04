"""Загрузка, валидация и нормализация артефактов: логи syslog/auth, nginx/apache, bash_history,
CSV (netflow / выгрузки событий), JSON/JSONL (в т.ч. события Windows)."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..config import settings

ALLOWED_EXT = {".log", ".txt", ".csv", ".json", ".jsonl", ".zip", ""}
UTC = timezone.utc
MONTHS = {m: i for i, m in enumerate(["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}


@dataclass
class Artifact:
    name: str
    data: bytes
    sha256: str = ""
    kind: str = "unknown"
    lines: int = 0

    def __post_init__(self):
        self.sha256 = hashlib.sha256(self.data).hexdigest()


@dataclass
class Record:
    ts: datetime | None
    source: str
    line_no: int
    kind: str  # auth | web | shell | cron | syslog | netflow | winevent | generic
    raw: str
    fields: dict[str, Any] = field(default_factory=dict)

    @property
    def ref(self) -> str:
        return f"{self.source}:{self.line_no}"

    def iso(self) -> str:
        return self.ts.strftime("%Y-%m-%d %H:%M:%S") if self.ts else "—"


class ValidationError(ValueError):
    pass


def load_artifacts(files: list[tuple[str, bytes]]) -> list[Artifact]:
    """Базовая валидация: расширения, размер, распаковка zip с защитой от zip-bomb и path traversal."""
    limit = settings.max_upload_mb * 1024 * 1024
    total = 0
    out: list[Artifact] = []
    for name, data in files:
        name = Path(name).name
        ext = Path(name).suffix.lower()
        if ext not in ALLOWED_EXT:
            raise ValidationError(f"Недопустимый тип файла: {name}")
        total += len(data)
        if total > limit:
            raise ValidationError(f"Превышен лимит загрузки {settings.max_upload_mb} МБ")
        if ext == ".zip":
            try:
                zf = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile:
                raise ValidationError(f"Архив {name} повреждён или не является ZIP")
            before = len(out)
            with zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    inner = Path(info.filename).name  # отбрасываем пути — защита от traversal
                    if Path(inner).suffix.lower() not in ALLOWED_EXT - {".zip"}:
                        continue
                    total += info.file_size
                    if total > limit * 3:
                        raise ValidationError("Архив слишком велик после распаковки")
                    if info.flag_bits & 0x1:
                        raise ValidationError(f"Архив {name} защищён паролем — распакуйте его или загрузите без пароля")
                    out.append(Artifact(inner, zf.read(info)))
            if len(out) == before:
                raise ValidationError(f"В архиве {name} нет текстовых выгрузок (.log, .txt, .csv, .json, .jsonl)")
        else:
            if b"\x00" in data[:4096]:
                raise ValidationError(f"Файл {name} похож на бинарный — поддерживаются только текстовые выгрузки")
            out.append(Artifact(name, data))
        if len(out) > settings.max_files:
            raise ValidationError(f"Слишком много файлов (лимит {settings.max_files})")
    if not out:
        raise ValidationError("Нет файлов для анализа")
    return out


# ------------------------------------------------------------------ regexes
RE_SYSLOG = re.compile(r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d\d:\d\d:\d\d) (?P<host>\S+) (?P<proc>[\w\-./]+?)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$")
RE_ISO_SYSLOG = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) (?P<host>\S+) (?P<proc>[\w\-./]+?)(?:\[(?P<pid>\d+)\])?: ?(?P<msg>.*)$")
RE_WEB = re.compile(r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)(?: (?P<proto>[^"]+))?" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
RE_EPOCH = re.compile(r"^#(\d{9,11})$")
RE_ANY_ISO = re.compile(r"(\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d)")


def _parse_iso(s: str) -> datetime | None:
    s = str(s).strip()
    if not s:
        return None
    try:
        if re.fullmatch(r"\d{10}(\.\d+)?", s):
            return datetime.fromtimestamp(float(s), UTC)
        if re.fullmatch(r"\d{13}", s):
            return datetime.fromtimestamp(int(s) / 1000, UTC)
        dt = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" ", "T", 1))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        m = RE_ANY_ISO.search(s)
        if m:
            return datetime.fromisoformat(m.group(1).replace(" ", "T")).replace(tzinfo=UTC)
    return None


def _parse_web_ts(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%d/%b/%Y:%H:%M:%S %z").astimezone(UTC)
    except ValueError:
        return None


def detect_kind(a: Artifact, text: str) -> str:
    head = text[:4000]
    n = a.name.lower()
    if n.endswith(".csv"):
        return "csv"
    if n.endswith((".json", ".jsonl")) or head.lstrip().startswith(("{", "[")):
        return "json"
    if "history" in n or RE_EPOCH.match(head.split("\n", 1)[0].strip() or ""):
        return "shell"
    if RE_WEB.match(head.split("\n", 1)[0]):
        return "web"
    if RE_SYSLOG.match(head.split("\n", 1)[0]) or RE_ISO_SYSLOG.match(head.split("\n", 1)[0]):
        return "syslog"
    return "generic"


def _year_hint(texts: list[str]) -> int:
    years: dict[int, int] = {}
    for t in texts:
        for y in re.findall(r"(?:\b|/)(20\d\d)(?:\b|-|:)", t[:200000]):
            years[int(y)] = years.get(int(y), 0) + 1
    return max(years, key=years.get) if years else datetime.now(UTC).year


def parse_artifacts(arts: list[Artifact]) -> tuple[list[Record], list[dict]]:
    texts = [a.data.decode("utf-8", errors="replace") for a in arts]
    year = _year_hint(texts)
    records: list[Record] = []
    manifest: list[dict] = []
    budget = settings.max_lines
    for a, text in zip(arts, texts):
        a.kind = detect_kind(a, text)
        before = len(records)
        lines = text.splitlines()[:budget]
        budget -= len(lines)
        a.lines = len(lines)
        if a.kind == "csv":
            records += _parse_csv(a.name, text)
        elif a.kind == "json":
            records += _parse_json(a.name, text)
        elif a.kind == "shell":
            records += _parse_shell(a.name, lines)
        else:
            records += _parse_lines(a.name, lines, year)
        manifest.append({"file": a.name, "sha256": a.sha256, "size": len(a.data), "type": a.kind,
                         "lines": a.lines, "records": len(records) - before})
        if budget <= 0:
            break
    records.sort(key=lambda r: (r.ts or datetime.min.replace(tzinfo=UTC), r.source, r.line_no))
    return records, manifest


def _parse_lines(name: str, lines: list[str], year: int) -> list[Record]:
    out = []
    for i, line in enumerate(lines, 1):
        if not line.strip():
            continue
        m = RE_WEB.match(line)
        if m:
            d = m.groupdict()
            out.append(Record(_parse_web_ts(d["ts"]), name, i, "web", line, {
                "ip": d["ip"], "method": d["method"], "path": d["path"], "status": int(d["status"]),
                "size": int(d["size"]) if d["size"].isdigit() else 0, "ua": d.get("ua") or "", "ref": d.get("ref") or ""}))
            continue
        m = RE_SYSLOG.match(line)
        ts = None
        if m:
            d = m.groupdict()
            try:
                ts = datetime(year, MONTHS[d["mon"]], int(d["day"]), *map(int, d["time"].split(":")), tzinfo=UTC)
            except (KeyError, ValueError):
                ts = None
        else:
            m = RE_ISO_SYSLOG.match(line)
            if m:
                d = m.groupdict()
                ts = _parse_iso(d["ts"])
        if m:
            proc = d["proc"].lower()
            kind = "auth" if proc in ("sshd", "sudo", "su", "useradd", "usermod", "passwd", "groupadd", "login", "systemd-logind") else (
                "cron" if proc in ("cron", "crond") else "syslog")
            out.append(Record(ts, name, i, kind, line, {"host": d["host"], "proc": d["proc"], "pid": d.get("pid"), "msg": d["msg"]}))
            continue
        out.append(Record(_parse_iso(line[:40]) if RE_ANY_ISO.search(line[:40]) else None, name, i, "generic", line, {"msg": line}))
    return out


def _parse_shell(name: str, lines: list[str]) -> list[Record]:
    out, ts = [], None
    for i, line in enumerate(lines, 1):
        s = line.strip()
        if not s:
            continue
        m = RE_EPOCH.match(s)
        if m:
            ts = datetime.fromtimestamp(int(m.group(1)), UTC)
            continue
        out.append(Record(ts, name, i, "shell", s, {"cmd": s, "user": "root" if "root" in name.lower() else ""}))
    return out


TS_KEYS = ("timestamp", "@timestamp", "time", "TimeCreated", "datetime", "date", "ts", "event_time")


def _norm_row(name: str, i: int, row: dict, raw: str) -> Record:
    ts = None
    for k in TS_KEYS:
        if k in row and row[k]:
            ts = _parse_iso(row[k])
            if ts:
                break
    lower = {k.lower(): v for k, v in row.items()}
    if "eventid" in lower or "event_id" in lower:
        kind = "winevent"
    elif "dst_ip" in lower or "dest_ip" in lower or "bytes_out" in lower:
        kind = "netflow"
    else:
        kind = "generic"
    return Record(ts, name, i, kind, raw[:500], row)


def _parse_csv(name: str, text: str) -> list[Record]:
    out = []
    reader = csv.DictReader(io.StringIO(text))
    for i, row in enumerate(reader, 2):
        out.append(_norm_row(name, i, row, ",".join(str(v) for v in row.values())))
    return out


def _parse_json(name: str, text: str) -> list[Record]:
    out = []
    s = text.strip()
    items: list[Any]
    if s.startswith("["):
        try:
            items = json.loads(s)
        except json.JSONDecodeError:
            items = []
        for i, it in enumerate(items, 1):
            if isinstance(it, dict):
                out.append(_norm_row(name, i, _flatten(it), json.dumps(it, ensure_ascii=False)))
    else:
        for i, line in enumerate(s.splitlines(), 1):
            try:
                it = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(it, dict):
                out.append(_norm_row(name, i, _flatten(it), line))
    return out


def _flatten(d: dict, prefix: str = "") -> dict:
    out = {}
    for k, v in d.items():
        if isinstance(v, dict):
            out.update(_flatten(v, f"{prefix}{k}."))
        else:
            out[f"{prefix}{k}"] = v
            out.setdefault(k, v)
    return out
