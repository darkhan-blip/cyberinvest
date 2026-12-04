"""Инструменты анализа Режима 1. Детекторы намеренно чувствительны: ложные срабатывания
снимаются на фазе критической самопроверки (critique.py), а не замалчиваются здесь."""
from __future__ import annotations

import ipaddress
import re
import statistics
from collections import defaultdict
from datetime import timedelta
from urllib.parse import unquote_plus

from .parsers import Record

# ------------------------------------------------------------------ helpers

def ip_class(ip: str) -> str:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    if a.is_private or a.is_loopback:
        # RFC 5737 (документационные сети) Python считает private — для демо трактуем их как внешние
        for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"):
            if a in ipaddress.ip_network(net):
                return "external"
        return "internal"
    return "external"


def _sig(kind, title, severity, confidence, entities, records, category, mitre=None, details=None):
    ts = [r.ts for r in records if r.ts]
    return {
        "type": kind, "title": title, "severity": severity, "confidence": confidence, "entities": entities,
        "refs": [r.ref for r in records][:40], "samples": [r.raw[:300] for r in records][:6],
        "first": min(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else None,
        "last": max(ts).strftime("%Y-%m-%d %H:%M:%S") if ts else None,
        "category": category, "mitre": mitre or [], "details": details or {},
    }


# ------------------------------------------------------------------ auth
RE_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(\S+) from (\S+)")
RE_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (\S+) from (\S+)")
RE_PREAUTH = re.compile(r"(?:Connection closed by|Did not receive identification string from|Disconnected from) (?:authenticating user \S+ )?(\d+\.\d+\.\d+\.\d+)")
RE_SUDO = re.compile(r"^\s*(\S+) : .*USER=(\S+) ; COMMAND=(.*)$")
RE_USERADD = re.compile(r"new user: name=([^,\s]+), UID=(\d+)")


def detect_auth(records: list[Record]) -> dict:
    fails: dict[str, list[Record]] = defaultdict(list)
    oks: dict[str, list[tuple[str, Record]]] = defaultdict(list)
    preauth: dict[str, list[Record]] = defaultdict(list)
    signals, sessions = [], []
    for r in records:
        if r.kind == "winevent":
            signals += _winevent(r)
            continue
        if r.kind != "auth":
            continue
        msg = r.fields.get("msg", "")
        if m := RE_FAIL.search(msg):
            fails[m.group(2)].append(r)
        elif m := RE_OK.search(msg):
            oks[m.group(2)].append((m.group(1), r))
            sessions.append({"user": m.group(1), "ip": m.group(2), "ts": r.iso(), "ref": r.ref})
        elif m := RE_PREAUTH.search(msg):
            preauth[m.group(1)].append(r)
        elif (m := RE_SUDO.search(msg)) and m.group(2) == "root":
            cmd = m.group(3).strip()
            shell = bool(re.search(r"/(ba|z|da)?sh$|su\b", cmd))
            if shell:
                signals.append(_sig("priv_esc", f"Повышение привилегий: {m.group(1)} → root shell ({cmd})", "high", 0.8,
                                    [f"user:{m.group(1)}"], [r], "Повышение привилегий", ["T1548.003"], {"user": m.group(1), "cmd": cmd}))
        elif m := RE_USERADD.search(msg):
            uid0 = m.group(2) == "0"
            signals.append(_sig("new_user", f"Создана учётная запись {m.group(1)}" + (" с UID=0 (скрытый root)" if uid0 else ""),
                                "critical" if uid0 else "medium", 0.9 if uid0 else 0.6, [f"user:{m.group(1)}"], [r],
                                "Закрепление", ["T1136.001"] + (["T1078.003"] if uid0 else []), {"user": m.group(1), "uid": m.group(2)}))
    all_ips = set(fails) | set(oks)
    for ip in all_ips:
        f = fails.get(ip, [])
        succ = [(u, r) for u, r in oks.get(ip, []) if f and r.ts and f[0].ts and r.ts >= f[0].ts]
        users = sorted({RE_FAIL.search(x.fields["msg"]).group(1) for x in f})
        if len(f) >= 5 and succ:
            u, sr = succ[0]
            signals.append(_sig("bruteforce_success", f"Подбор пароля SSH с {ip} ({len(f)} неудач) и успешный вход как «{u}»",
                                "critical", 0.95, [f"ip:{ip}", f"user:{u}"], f[:3] + [sr], "Первоначальный доступ",
                                ["T1110.001", "T1078"], {"ip": ip, "failures": len(f), "user": u, "users_tried": users[:15],
                                                          "success_at": sr.iso(), "success_ref": sr.ref}))
        elif len(f) >= 5:
            signals.append(_sig("bruteforce", f"Подбор пароля SSH с {ip}: {len(f)} неудачных попыток", "high", 0.7,
                                [f"ip:{ip}"], f, "Подбор пароля", ["T1110"], {"ip": ip, "failures": len(f), "users_tried": users}))
        elif f and succ:
            u, sr = succ[0]
            signals.append(_sig("fail_then_success", f"Успешный вход «{u}» с {ip} после {len(f)} неудачной(ых) попытки(ок)",
                                "medium", 0.5, [f"ip:{ip}", f"user:{u}"], f + [sr], "Аутентификация", ["T1078"],
                                {"ip": ip, "failures": len(f), "user": u, "hour": sr.ts.hour if sr.ts else None}))
        elif f:
            signals.append(_sig("few_failures", f"Попытки подбора с {ip} ({len(f)}) без успешного входа", "medium", 0.4,
                                [f"ip:{ip}"], f, "Подбор пароля", ["T1110"], {"ip": ip, "failures": len(f), "users_tried": users}))
    for ip, rs in preauth.items():
        if len(rs) >= 10:
            gaps = [(b.ts - a.ts).total_seconds() for a, b in zip(rs, rs[1:]) if a.ts and b.ts]
            signals.append(_sig("ssh_probe", f"Массовые SSH-соединения без аутентификации с {ip} ({len(rs)})", "medium", 0.5,
                                [f"ip:{ip}"], rs, "Разведка", ["T1046"],
                                {"ip": ip, "count": len(rs), "mean_gap_s": round(statistics.mean(gaps), 1) if gaps else None,
                                 "gap_stdev_s": round(statistics.pstdev(gaps), 1) if len(gaps) > 1 else None}))
    return {"signals": signals, "sessions": sessions}


WIN_RULES = {
    "4720": ("new_user", "Создана учётная запись (4720)", "medium", "Закрепление", ["T1136"]),
    "4732": ("priv_esc", "Пользователь добавлен в привилегированную группу (4732)", "high", "Повышение привилегий", ["T1098"]),
    "1102": ("antiforensics", "Очищен журнал безопасности (1102)", "critical", "Сокрытие следов", ["T1070.001"]),
    "7045": ("persistence", "Установлена новая служба (7045)", "high", "Закрепление", ["T1543.003"]),
}


def _winevent(r: Record) -> list[dict]:
    eid = str(r.fields.get("EventID") or r.fields.get("event_id") or r.fields.get("EventId") or "")
    out = []
    if eid in WIN_RULES:
        k, t, sev, cat, mitre = WIN_RULES[eid]
        out.append(_sig(k, t, sev, 0.7, [], [r], cat, mitre, {"event_id": eid}))
    if eid == "4104":
        sb = str(r.fields.get("ScriptBlockText", ""))
        if re.search(r"-enc|FromBase64String|DownloadString|IEX", sb, re.I):
            out.append(_sig("download_exec", "Подозрительный PowerShell (encoded/IEX/DownloadString)", "high", 0.75, [], [r],
                            "Выполнение", ["T1059.001"], {"script": sb[:200]}))
    return out


# ------------------------------------------------------------------ web
SCANNER_UA = re.compile(r"sqlmap|nikto|nessus|openvas|qualys|nmap|masscan|dirbuster|gobuster|wpscan|acunetix|zgrab|nuclei", re.I)
CRAWLER_UA = re.compile(r"googlebot|bingbot|yandexbot|baiduspider|duckduckbot", re.I)
SQLI = re.compile(r"union\s+select|'\s*or\s*'1'\s*=\s*'1|pg_sleep|sleep\(\d|information_schema|--$|;\s*select|'$", re.I)
TRAVERSAL = re.compile(r"\.\./|\.\.%2f|%2e%2e/|/etc/passwd|\.env\b", re.I)
WEBSHELL_PATH = re.compile(r"/(?:uploads?|images?|files|tmp)/[^?]*\.(?:php\d?|phtml|jsp|aspx?)", re.I)
CMD_PARAM = re.compile(r"[?&](?:cmd|exec|command|c|q)=([^&]+)", re.I)


def detect_web(records: list[Record]) -> dict:
    by_ip: dict[str, list[Record]] = defaultdict(list)
    for r in records:
        if r.kind == "web":
            by_ip[r.fields["ip"]].append(r)
    signals = []
    stats = []
    for ip, rs in by_ip.items():
        uas = {r.fields.get("ua", "") for r in rs}
        n404 = [r for r in rs if r.fields["status"] == 404]
        scanner = [r for r in rs if SCANNER_UA.search(r.fields.get("ua", ""))]
        sqli = [r for r in rs if SQLI.search(unquote_plus(r.fields["path"]))]
        trav = [r for r in rs if TRAVERSAL.search(unquote_plus(r.fields["path"]))]
        shells = [r for r in rs if WEBSHELL_PATH.search(r.fields["path"]) and r.fields["status"] == 200]
        uploads = [r for r in rs if r.fields["method"] == "POST" and re.search(r"upload", r.fields["path"], re.I)]
        stats.append({"ip": ip, "requests": len(rs), "404": len(n404), "ua": sorted(uas)[:3]})
        if scanner or len(n404) >= 20:
            tool = SCANNER_UA.search(" ".join(uas))
            signals.append(_sig("web_scan", f"Сканирование веб-приложения с {ip}" + (f" ({tool.group(0)})" if tool else f" ({len(n404)} ответов 404)"),
                                "medium", 0.6, [f"ip:{ip}"], (scanner or n404), "Разведка", ["T1595.002"],
                                {"ip": ip, "requests": len(rs), "n404": len(n404), "ua": sorted(uas)[:3], "scanner": tool.group(0) if tool else None}))
        if sqli:
            signals.append(_sig("sqli", f"Попытки SQL-инъекций с {ip} ({len(sqli)})", "high", 0.75, [f"ip:{ip}"], sqli,
                                "Эксплуатация веб-приложения", ["T1190"], {"ip": ip, "count": len(sqli), "ua": sorted(uas)[:3]}))
        if trav:
            signals.append(_sig("traversal", f"Попытки обхода каталогов / чтения файлов с {ip} ({len(trav)})", "high", 0.7, [f"ip:{ip}"], trav,
                                "Эксплуатация веб-приложения", ["T1083"], {"ip": ip, "count": len(trav), "ua": sorted(uas)[:3]}))
        if shells:
            cmds = [unquote_plus(m.group(1)) for r in shells if (m := CMD_PARAM.search(r.fields["path"]))]
            paths = sorted({r.fields["path"].split("?")[0] for r in shells})
            signals.append(_sig("webshell", f"Веб-шелл {', '.join(paths)}: выполнение команд с {ip}", "critical",
                                0.9 if cmds else 0.6, [f"ip:{ip}"] + [f"file:{p}" for p in paths], uploads + shells,
                                "Выполнение / веб-шелл", ["T1505.003", "T1059.004"],
                                {"ip": ip, "paths": paths, "commands": cmds, "upload_refs": [u.ref for u in uploads]}))
    return {"signals": signals, "per_ip": sorted(stats, key=lambda s: -s["requests"])[:30]}


# ------------------------------------------------------------------ commands
CMD_RULES = [
    ("download_exec", r"(?:wget|curl)\s+[^|;]*https?://|\|\s*(?:ba)?sh\b|Invoke-WebRequest|certutil.*-urlcache", "Загрузка и запуск инструментов", "high", ["T1105"]),
    ("exec_tmp", r"chmod\s+\+x\s+/(?:tmp|dev/shm|var/tmp)|^/(?:tmp|dev/shm)/\S+", "Выполнение из временного каталога", "high", ["T1059.004"]),
    ("persistence_cron", r"crontab|/etc/cron", "Закрепление через cron", "high", ["T1053.003"]),
    ("persistence_ssh", r"authorized_keys", "Закрепление через SSH-ключ", "critical", ["T1098.004"]),
    ("account", r"\buseradd\b|\busermod\b.*-aG|\bpasswd\s+\S+", "Манипуляции с учётными записями", "high", ["T1136.001"]),
    ("cred_access", r"/etc/shadow|\.pgpass|mimikatz|lsass|\.aws/credentials", "Доступ к учётным данным", "high", ["T1003.008"]),
    ("collection", r"\bpg_dump\b|\bmysqldump\b|\btar\s+c\w*z|\bzip\s+-r|\b7z\s+a\b", "Сбор / архивирование данных", "medium", ["T1560.001", "T1005"]),
    ("exfil", r"curl\s+-T|ftp://|\bscp\s+\S+\s+\S+@|\brclone\b|\bnc\s+\S+\s+\d+\s*<", "Выгрузка данных за периметр", "critical", ["T1048"]),
    ("antiforensics", r"history\s+-c|unset\s+HISTFILE|\bshred\b|sed\s+-i.*?/var/log|rm\s+-\w*f\w*\s+/var/log|wevtutil\s+cl", "Сокрытие следов", "high", ["T1070.003", "T1070.002"]),
]
RE_URL = re.compile(r"(?:https?|ftp)://[^\s'\"|;]+")
RE_IP = re.compile(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b")


def detect_commands(records: list[Record]) -> dict:
    hits: dict[str, list[Record]] = defaultdict(list)
    cron_tmp: list[Record] = []
    for r in records:
        if r.kind == "shell":
            text = r.fields["cmd"]
        elif r.kind == "cron":
            text = r.fields.get("msg", "")
            if re.search(r"CMD \(.*?/(?:tmp|dev/shm)/", text):
                cron_tmp.append(r)
            continue
        else:
            continue
        for key, pat, *_ in CMD_RULES:
            if re.search(pat, text, re.I):
                hits[key].append(r)
    signals = []
    meta = {k: (t, s, m) for k, _, t, s, m in CMD_RULES}
    for key, rs in hits.items():
        t, sev, mitre = meta[key]
        text = " ".join(r.raw for r in rs)
        ents = [f"ip:{ip}" for ip in sorted(set(RE_IP.findall(text)))] + [f"url:{u}" for u in sorted(set(RE_URL.findall(text)))]
        files = sorted(set(re.findall(r"(/(?:tmp|dev/shm|var/tmp|root/\.ssh)/[\w.\-/]+)", text)))
        ents += [f"file:{f}" for f in files]
        first = rs[0].raw if len(rs[0].raw) <= 70 else rs[0].raw[:67] + "…"
        title = f"{t}: «{first}»" + (f" и ещё {len(rs) - 1}" if len(rs) > 1 else "")
        signals.append(_sig(f"cmd_{key}", title, sev, 0.85, ents, rs, t, mitre,
                            {"commands": [r.raw for r in rs], "files": files}))
    if cron_tmp:
        gaps = [(b.ts - a.ts).total_seconds() for a, b in zip(cron_tmp, cron_tmp[1:]) if a.ts and b.ts]
        cmd = re.search(r"CMD \((.*)\)", cron_tmp[0].fields["msg"])
        signals.append(_sig("cron_tmp_exec", f"Планировщик cron запускает файл из /tmp ({len(cron_tmp)} раз)", "high", 0.9,
                            [f"file:{f}" for f in re.findall(r"(/tmp/[\w.\-]+)", cron_tmp[0].raw)], cron_tmp, "Закрепление",
                            ["T1053.003"], {"command": cmd.group(1) if cmd else "", "runs": len(cron_tmp),
                                            "period_s": round(statistics.median(gaps)) if gaps else None}))
    return {"signals": signals}


# ------------------------------------------------------------------ network
def _int(v) -> int:
    try:
        return int(float(v))
    except (TypeError, ValueError):
        return 0


def detect_network(records: list[Record], large_bytes: int = 500_000_000) -> dict:
    flows = [r for r in records if r.kind == "netflow"]
    signals = []
    groups: dict[tuple, list[Record]] = defaultdict(list)
    for r in flows:
        f = {k.lower(): v for k, v in r.fields.items()}
        src, dst = f.get("src_ip", ""), f.get("dst_ip") or f.get("dest_ip", "")
        bout = _int(f.get("bytes_out"))
        if bout >= large_bytes:
            cls = ip_class(dst)
            signals.append(_sig("large_outbound", f"Крупная исходящая передача {bout / 1e9:.2f} ГБ: {src} → {dst}:{f.get('dst_port')}",
                                "high", 0.6, [f"ip:{src}", f"ip:{dst}"], [r], "Утечка данных", ["T1048", "T1030"],
                                {"src": src, "dst": dst, "dst_port": f.get("dst_port"), "bytes": bout, "dst_class": cls,
                                 "hour": r.ts.hour if r.ts else None, "minute": r.ts.minute if r.ts else None}))
        if ip_class(dst) == "external":
            groups[(src, dst, str(f.get("dst_port")))].append(r)
    for (src, dst, port), rs in groups.items():
        rs = [r for r in rs if r.ts]
        if len(rs) < 6:
            continue
        gaps = [(b.ts - a.ts).total_seconds() for a, b in zip(rs, rs[1:])]
        mean = statistics.mean(gaps)
        cv = statistics.pstdev(gaps) / mean if mean else 1
        avg_bytes = statistics.mean(_int({k.lower(): v for k, v in r.fields.items()}.get("bytes_out")) for r in rs)
        if cv < 0.15 and avg_bytes < 50_000:
            signals.append(_sig("beacon", f"Периодические соединения (маячок C2) {src} → {dst}:{port}: {len(rs)} шт., период ≈{mean / 60:.1f} мин",
                                "high", 0.8, [f"ip:{src}", f"ip:{dst}"], rs, "Управление (C2)", ["T1071.001", "T1029"],
                                {"src": src, "dst": dst, "port": port, "count": len(rs), "period_s": round(mean), "cv": round(cv, 3),
                                 "avg_bytes": round(avg_bytes)}))
    return {"signals": signals, "flows": len(flows)}


# ------------------------------------------------------------------ correlation
def correlate(records: list[Record], signals: list[dict]) -> dict:
    """Сквозная корреляция: внешние IP, встречающиеся в нескольких источниках, и окно атаки."""
    ip_sources: dict[str, set[str]] = defaultdict(set)
    for r in records:
        for ip in dict.fromkeys(RE_IP.findall(r.raw)):  # без set: порядок не зависит от процесса (кэш ответов ИИ)
            if ip_class(ip) == "external":
                ip_sources[ip].add(r.source)
    multi = {ip: sorted(s) for ip, s in ip_sources.items() if len(s) >= 2}
    serious = [s for s in signals if s["severity"] in ("critical", "high") and s["first"]]
    window = (min(s["first"] for s in serious), max(s["last"] for s in serious)) if serious else (None, None)
    return {"multi_source_ips": multi, "attack_window": window}


def build_entity_graph(signals: list[dict], sessions: list[dict], host: str, host_ip: str | None = None) -> dict:
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}

    def node(nid, label, typ, risk=0):
        n = nodes.setdefault(nid, {"id": nid, "label": label, "type": typ, "risk": 0, "signals": []})
        n["risk"] = max(n["risk"], risk)
        return n

    def edge(a, b, label):
        edges.setdefault((a, b, label), {"source": a, "target": b, "label": label})

    hid = f"host:{host}"
    node(hid, host, "host", 50)
    sev_risk = {"critical": 95, "high": 75, "medium": 45, "low": 20, "info": 5}
    for s in signals:
        risk = sev_risk.get(s["severity"], 10)
        for e in s["entities"]:
            typ, _, val = e.partition(":")
            if typ == "ip" and val == host_ip:
                continue  # адрес самого исследуемого узла — это и есть host
            if typ == "ip":
                n = node(e, val, "ip_" + ip_class(val), risk)
                n["signals"].append(s["title"])
                if s["type"] in ("large_outbound", "beacon"):
                    if e != f"ip:{s['details'].get('src')}":
                        edge(hid, e, "утечка" if s["type"] == "large_outbound" else "C2-маячок")
                elif s["type"] in ("cmd_download_exec", "cmd_exfil"):
                    edge(hid, e, "загрузка" if s["type"] == "cmd_download_exec" else "выгрузка")
                else:
                    edge(e, hid, {"web_scan": "сканирование", "sqli": "SQLi", "traversal": "traversal", "webshell": "веб-шелл"}.get(s["type"], s["category"].lower()))
            elif typ == "user":
                node(e, val, "user", risk)["signals"].append(s["title"])
                edge(e, hid, "учётная запись")
            elif typ == "file":
                node(e, val, "file", risk)["signals"].append(s["title"])
                edge(hid, e, "файл")
            elif typ == "url":
                node(e, val[:48], "url", risk)
                edge(hid, e, "обращение")
    for sess in sessions:
        uid, iid = f"user:{sess['user']}", f"ip:{sess['ip']}"
        node(uid, sess["user"], "user")
        node(iid, sess["ip"], "ip_" + ip_class(sess["ip"]))
        edge(iid, uid, "вход SSH")
    return {"nodes": list(nodes.values()), "edges": list(edges.values())}
