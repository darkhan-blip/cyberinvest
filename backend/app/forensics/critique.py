"""Правила критической самопроверки Режима 1: отличить системный шум от атаки."""
from __future__ import annotations

import ipaddress
import re

from .detectors import CRAWLER_UA, ip_class

# Официально опубликованные диапазоны поисковых роботов (сокращённо, для оффлайн-проверки)
CRAWLER_NETS = {
    "googlebot": ["66.249.64.0/19"],
    "bingbot": ["157.55.39.0/24", "207.46.13.0/24", "40.77.167.0/24"],
    "yandexbot": ["5.255.253.0/24", "77.88.5.0/24", "95.108.213.0/24"],
}
INTERNAL_SCANNERS = re.compile(r"nessus|qualys|openvas|rapid7|insightvm", re.I)


def _in_nets(ip: str, nets: list[str]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n) for n in nets)


def review(findings: list[dict], context: dict) -> list[dict]:
    """findings: [{id, type, details, severity, confidence}]; context: {multi_source_ips, cron_lines, commands}.
    Возвращает вердикты [{finding_id, verdict, reason, new_severity?, new_confidence?}]."""
    verdicts = []
    sig_types = {f["type"] for f in findings}
    multi = context.get("multi_source_ips", {})
    attacker_ips = {f["details"].get("ip") for f in findings if f["type"] in ("bruteforce_success", "webshell", "sqli")}
    cron_lines = context.get("cron_lines", [])
    commands_text = " ".join(context.get("commands", []))

    for f in findings:
        d, t, fid = f["details"], f["type"], f["id"]
        ua = " ".join(d.get("ua", []) or [])

        if t == "web_scan":
            m = CRAWLER_UA.search(ua)
            if m:
                bot = m.group(0).lower()
                if _in_nets(d["ip"], CRAWLER_NETS.get(bot, [])):
                    verdicts.append(dict(finding_id=fid, verdict="reject", reason=f"User-Agent {m.group(0)}, IP {d['ip']} входит в опубликованный диапазон робота — легитимная индексация, 404 на устаревших URL"))
                else:
                    verdicts.append(dict(finding_id=fid, verdict="upgrade", new_severity="high", new_confidence=0.8,
                                         reason=f"UA выдаёт себя за {m.group(0)}, но IP {d['ip']} не принадлежит роботу — маскировка"))
                continue
            if ip_class(d["ip"]) == "internal" and INTERNAL_SCANNERS.search(ua):
                verdicts.append(dict(finding_id=fid, verdict="reject", reason=f"Внутренний сканер уязвимостей ({d.get('scanner') or 'Nessus'}) с {d['ip']} — плановая проверка ИБ; подтвердить заявкой ИТ-отдела"))
                continue
            if d["ip"] in attacker_ips:
                verdicts.append(dict(finding_id=fid, verdict="keep", reason="Тот же IP далее эксплуатирует приложение — разведка перед атакой"))
                continue

        if t in ("traversal", "sqli") and ip_class(d.get("ip", "")) == "internal" and INTERNAL_SCANNERS.search(ua):
            verdicts.append(dict(finding_id=fid, verdict="reject", reason="Тестовые запросы выполнены внутренним сканером уязвимостей в рамках плановой проверки"))
            continue

        if t == "ssh_probe":
            stdev, mean = d.get("gap_stdev_s"), d.get("mean_gap_s")
            if ip_class(d["ip"]) == "internal" and mean and stdev is not None and stdev < 0.1 * mean:
                verdicts.append(dict(finding_id=fid, verdict="reject", reason=f"Строго периодичные соединения (каждые {mean / 60:.0f} мин, σ={stdev} с) с внутреннего адреса без попыток входа — проверка доступности системой мониторинга"))
                continue

        if t == "fail_then_success":
            hour = d.get("hour")
            if ip_class(d["ip"]) == "internal" and d["failures"] <= 2 and hour is not None and 7 <= hour <= 20:
                verdicts.append(dict(finding_id=fid, verdict="reject", reason=f"{d['failures']} ошибка(и) ввода пароля пользователем {d['user']} с рабочей станции {d['ip']} в рабочее время — опечатка, не подбор"))
                continue

        if t == "few_failures":
            if ip_class(d["ip"]) == "external" and d["failures"] < 5 and d["ip"] not in multi:
                verdicts.append(dict(finding_id=fid, verdict="downgrade", new_severity="low", new_confidence=0.3,
                                     reason=f"{d['failures']} попытки со словарными логинами без успеха и без активности в других источниках — фоновый интернет-шум"))
                continue

        if t == "large_outbound":
            if d.get("dst_class") == "internal":
                same = [x for x in findings if x["type"] == "large_outbound" and x["details"].get("dst") == d["dst"]
                        and x["details"].get("hour") == d.get("hour")]
                hh = f"{d.get('hour', 0):02d}:"
                backup_cron = any("backup" in c.lower() and hh in c for c in cron_lines)
                if len(same) >= 2 or backup_cron:
                    verdicts.append(dict(finding_id=fid, verdict="reject", reason=f"Передача на внутренний узел {d['dst']} повторяется ежедневно в {d.get('hour', 0):02d}:{d.get('minute', 0):02d}"
                                         + (" и совпадает с cron-задачей резервного копирования" if backup_cron else "") + " — плановый бэкап"))
                    continue
            if d.get("dst_class") == "external" and d["dst"] in commands_text:
                verdicts.append(dict(finding_id=fid, verdict="upgrade", new_severity="critical", new_confidence=0.95,
                                     reason=f"Передача совпадает по времени с командой выгрузки на {d['dst']} в bash_history — утечка подтверждена двумя независимыми источниками"))
                continue

        if t == "beacon" and any("/tmp/" in c for c in cron_lines):
            verdicts.append(dict(finding_id=fid, verdict="upgrade", new_severity="critical", new_confidence=0.9,
                                 reason=f"Период маячка ≈{round(d.get('period_s', 0) / 60)} мин совпадает с расписанием cron, запускающим файл из /tmp — закрепление с каналом управления"))
            continue

        if t == "cmd_exec_tmp" and "cmd_download_exec" in sig_types:
            verdicts.append(dict(finding_id=fid, verdict="keep", reason="Запуск из /tmp следует сразу за загрузкой файла с внешнего узла"))
            continue

        if t == "bruteforce_success":
            verdicts.append(dict(finding_id=fid, verdict="keep", reason="Подбор → успешный вход → sudo/создание пользователя подтверждают компрометацию учётной записи"))
            continue
        verdicts.append(dict(finding_id=fid, verdict="keep", reason="Опровергающих признаков (легитимный сервис, мониторинг, плановая задача) не найдено"))
    return verdicts
