"""Анализ логов botsv1 (WinEventLog + DNS): поиск подозрительных событий.

Запуск:  python analysis.py [путь_к_json]
По умолчанию читает data/botsv1.json. Результаты пишутся в output/ и data/.

Этапы:
  1. Загрузка в pandas и нормализация (списки -> строки, единое время, имена колонок).
  2. Анализ: правила по EventCode (WinEventLog) и эвристики для DNS-доменов.
  3. Визуализация: топ-10 подозрительных событий (seaborn/matplotlib).
"""
import json
import math
import re
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

BASE = Path(__file__).parent
SRC = Path(sys.argv[1]) if len(sys.argv) > 1 else BASE / "data" / "botsv1.json"
OUT = BASE / "output"
OUT.mkdir(exist_ok=True)

MONTHS = {m: i for i, m in enumerate(
    ["january", "february", "march", "april", "may", "june", "july", "august",
     "september", "october", "november", "december"], start=1)}


# =====================================================================
# ЭТАП 1. Загрузка и нормализация
# =====================================================================
def pick(value):
    """Поле в Splunk-экспорте бывает строкой ИЛИ списком (например ['-', 'we8229srv$']).
    Возвращаем одно осмысленное значение: последний элемент, не равный '-'."""
    if isinstance(value, list):
        good = [v for v in value if v not in ("-", "", None)]
        return good[-1] if good else None
    if value in ("-", ""):
        return None
    return value


def parse_time(res):
    """Единое время. У Windows-событий есть _time ('2016-08-28 16:02:17.000 MDT'),
    у DNS - только date_* поля (год, месяц словом, день, час...)."""
    if res.get("_time"):
        return pd.to_datetime(res["_time"].rsplit(" ", 1)[0], errors="coerce")
    try:
        return pd.Timestamp(
            year=int(res["date_year"]), month=MONTHS[res["date_month"].lower()],
            day=int(res["date_mday"]), hour=int(res["date_hour"]),
            minute=int(res["date_minute"]), second=int(res["date_second"]))
    except (KeyError, ValueError):
        return pd.NaT


def load(path):
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    win, dns = [], []
    for item in raw:
        r = item.get("result", item)
        if r.get("LogName") == "DNS":
            dns.append({
                "time": parse_time(r),
                "host": pick(r.get("ComputerName")),
                "client_ip": pick(r.get("ClientIP")),
                "query": (pick(r.get("QueryName")) or "").lower().rstrip("."),
                "qtype": pick(r.get("QueryType")),
                "rcode": pick(r.get("ResponseCode")),
                "tags": ",".join(r.get("eventtype", [])) if isinstance(r.get("eventtype"), list) else r.get("eventtype"),
            })
        else:
            msg = r.get("Message", "")
            logon_type = re.search(r"Logon Type:\s+(\d+)", msg)
            win.append({
                "time": parse_time(r),
                "host": (pick(r.get("ComputerName")) or "").split(".")[0],
                "event_code": int(r["EventCode"]),
                "description": pick(r.get("signature")) or pick(r.get("TaskCategory")),
                "account": pick(r.get("Account_Name")),
                "process": pick(r.get("Process_Name")) or pick(r.get("New_Process_Name")),
                "cmdline": pick(r.get("Process_Command_Line")),
                "logon_type": int(logon_type.group(1)) if logon_type else None,
                "exit_status": pick(r.get("Exit_Status")),
                "message": msg,
            })
    win_df, dns_df = pd.DataFrame(win), pd.DataFrame(dns)
    # очистка: дубликаты, пустые времена, регистр
    win_df = win_df.drop_duplicates().dropna(subset=["time"]).sort_values("time").reset_index(drop=True)
    dns_df = dns_df.drop_duplicates().dropna(subset=["time"]).sort_values("time").reset_index(drop=True)
    win_df["process_name"] = win_df["process"].str.split("\\").str[-1]
    win_df["is_machine_account"] = win_df["account"].fillna("").str.endswith("$")
    return win_df, dns_df


# =====================================================================
# ЭТАП 2а. WinEventLog: правила по EventCode
# =====================================================================
# EventCode -> (название угрозы, серьёзность 1-4)
EVENT_RULES = {
    4625: ("Неудачный вход (возможный брутфорс)", 3),
    4648: ("Вход с явными учётными данными", 2),
    4672: ("Назначены особые привилегии при входе", 2),
    4703: ("Изменение прав токена (эскалация привилегий)", 2),
    4720: ("Создана учётная запись", 3),
    4724: ("Попытка сброса пароля", 3),
    4728: ("Добавление в глобальную группу безопасности", 4),
    4732: ("Добавление в локальную группу (напр. Administrators)", 4),
    4697: ("Установлена служба (персистентность)", 4),
    4698: ("Создана задача планировщика (персистентность)", 4),
    4719: ("Изменена политика аудита", 4),
    1102: ("Очищен журнал безопасности (заметание следов)", 4),
}
SUSPICIOUS_CMD = re.compile(
    r"(-enc\b|-encodedcommand|mimikatz|certutil.*-urlcache|bitsadmin|net\s+user|"
    r"whoami|vssadmin.*delete|powershell.*downloadstring)", re.I)
SENSITIVE_OBJECT = re.compile(r"(\\config\\SAM|lsass|ntds\.dit|\\config\\SYSTEM)", re.I)
TRUSTED_PROCS = {"svchost.exe", "TiWorker.exe", "services.exe"}  # штатные процессы Windows
SEVERITY_NAME = {1: "low", 2: "medium", 3: "high", 4: "critical"}


def analyze_windows(df):
    rows = []
    for _, e in df.iterrows():
        code, rule, sev, ctx = e.event_code, None, 0, ""
        if code in EVENT_RULES:
            rule, sev = EVENT_RULES[code]
            # смягчаем: штатный процесс + машинная учётка = чаще всего норма
            if e.process_name in TRUSTED_PROCS and e.is_machine_account:
                sev, ctx = 1, "штатный процесс Windows + машинная учётка"
        elif code == 4624 and e.logon_type in (3, 10):
            rule = "Сетевой/RDP-вход (type %d)" % e.logon_type
            sev = 1 if e.is_machine_account else 3
            ctx = "машинная учётка (SYSTEM)" if e.is_machine_account else "вход пользователя по сети"
        elif code == 4688 and isinstance(e.cmdline, str) and SUSPICIOUS_CMD.search(e.cmdline):
            rule, sev = "Подозрительная командная строка", 4
        elif code == 4656 and SENSITIVE_OBJECT.search(e.message):
            rule, sev = "Доступ к чувствительному объекту (SAM/LSASS)", 4
        if rule:
            rows.append({**e.drop("message").to_dict(), "rule": rule, "severity": sev,
                         "severity_name": SEVERITY_NAME[sev], "context": ctx})
    return pd.DataFrame(rows)


# =====================================================================
# ЭТАП 2б. DNS: эвристики по домену
# =====================================================================
POPULAR = {"google.com", "microsoft.com", "windows.com", "github.com", "python.org",
           "amazonaws.com", "office.com", "yahoo.com", "bing.com"}
BAD_WORDS = ("malicious", "evil", "phish", "botnet", "payload", "trojan", "exploit")
C2_LABELS = {"c2", "cnc", "beacon", "bot", "rat", "panel"}
BAD_TLDS = {"tk", "xyz", "top", "click", "gq", "ml", "cf", "work", "zip"}


def entropy(s):
    """Энтропия Шеннона: у случайных строк (DGA) она выше, чем у слов."""
    if not s:
        return 0.0
    return -sum((s.count(c) / len(s)) * math.log2(s.count(c) / len(s)) for c in set(s))


def score_domain(q):
    labels = q.split(".")
    tld = labels[-1]
    sld = labels[-2] if len(labels) >= 2 else labels[0]
    registered = ".".join(labels[-2:])
    reasons, score = [], 0
    if registered in POPULAR:
        return 0, ["домен из списка популярных"]
    if entropy(sld) >= 2.5 and len(sld) >= 8:
        score += 1; reasons.append(f"высокая энтропия имени ({entropy(sld):.2f})")
    if sum(c.isdigit() for c in sld) / len(sld) >= 0.25:
        score += 1; reasons.append("много цифр в имени")
    if sum(c in "aeiou" for c in sld) / len(sld) < 0.2 and len(sld) >= 8:
        score += 1; reasons.append("почти нет гласных (похоже на DGA)")
    if re.search(r"[a-z]\d+[a-z]", sld):
        score += 1; reasons.append("цифры вперемешку с буквами (признак случайной генерации)")
    if any(w in q for w in BAD_WORDS):
        score += 2; reasons.append("подозрительное слово в домене")
    if set(labels[:-2]) & C2_LABELS:
        score += 2; reasons.append("поддомен как у C2 (c2/cnc/beacon)")
    if len(labels) >= 5:
        score += 1; reasons.append("слишком глубокая вложенность поддоменов")
    if tld in BAD_TLDS:
        score += 1; reasons.append(f"рисковая зона .{tld}")
    return score, reasons


def analyze_dns(df, threshold=3, burst=20):
    df = df.copy()
    res = df["query"].apply(score_domain)
    df["dns_score"] = [r[0] for r in res]
    df["reasons"] = ["; ".join(r[1]) for r in res]
    # частота обращений клиента к одному домену (маячки/beaconing)
    df["repeat_count"] = df.groupby(["client_ip", "query"])["query"].transform("count")
    flagged = (df["dns_score"] >= threshold) | (df["repeat_count"] >= burst)
    return df, df[flagged].copy()


# =====================================================================
# ЭТАП 3. Визуализация топ-10
# =====================================================================
def plot_top10(win_sus, dns_sus):
    sns.set_theme(style="whitegrid")
    palette = {"low": "#7fb3d5", "medium": "#f5b041", "high": "#e67e22", "critical": "#c0392b"}

    # Windows: группируем по правилу + процессу, берём топ-10
    w = (win_sus.assign(label=lambda d: d["event_code"].astype(str) + " · "
                        + d["rule"].str.split(" \\(").str[0] + "\n"
                        + d["process_name"].fillna(
                            d["is_machine_account"].map({True: "машинная учётка (SYSTEM)", False: "учётка пользователя"})))
         .groupby(["label", "severity_name"]).size().reset_index(name="count")
         .sort_values("count", ascending=False).head(10))
    # DNS: сами подозрительные домены по баллу
    d = dns_sus.sort_values("dns_score", ascending=False).head(10)

    fig, axes = plt.subplots(1, 2, figsize=(15, 6), gridspec_kw={"width_ratios": [1.5, 1]})
    sns.barplot(data=w, y="label", x="count", hue="severity_name", palette=palette,
                dodge=False, ax=axes[0])
    axes[0].set_title("WinEventLog: подозрительные события (топ-10)", loc="left")
    axes[0].set_xlabel("Количество событий"); axes[0].set_ylabel("")
    axes[0].legend(title="Серьёзность", loc="lower right")
    for c in axes[0].containers:
        axes[0].bar_label(c, padding=3)

    if len(d):
        sns.barplot(data=d, y="query", x="dns_score", color="#8e44ad", ax=axes[1])
        axes[1].bar_label(axes[1].containers[0], padding=3)
    axes[1].set_title("DNS: подозрительные домены")
    axes[1].set_xlabel("Балл риска (порог = 3)"); axes[1].set_ylabel("")
    fig.suptitle("botsv1: топ-10 подозрительных событий", fontsize=15, weight="bold")
    fig.tight_layout()
    fig.savefig(OUT / "top10_suspicious.png", dpi=150)
    plt.close(fig)


# =====================================================================
def main():
    win, dns = load(SRC)
    print(f"Загружено: WinEventLog = {len(win)}, DNS = {len(dns)}")
    win.drop(columns="message").to_csv(BASE / "data" / "win_normalized.csv", index=False)
    dns.to_csv(BASE / "data" / "dns_normalized.csv", index=False)

    win_sus = analyze_windows(win)
    dns_scored, dns_sus = analyze_dns(dns)
    win_sus.to_csv(OUT / "suspicious_windows.csv", index=False)
    dns_scored.to_csv(OUT / "dns_scored.csv", index=False)
    dns_sus.to_csv(OUT / "suspicious_dns.csv", index=False)

    print("\n=== WinEventLog: сводка по EventID ===")
    print(win["event_code"].value_counts().rename("всего").to_frame()
          .join(win_sus.groupby("event_code").size().rename("подозрительных")).fillna(0).astype(int))
    print("\nПодозрительные Windows-события по правилам:")
    print(win_sus.groupby(["event_code", "rule", "severity_name"]).size().rename("кол-во").to_string())

    print("\n=== DNS: оценка доменов ===")
    print(dns_scored[["query", "client_ip", "dns_score", "reasons"]].to_string(index=False))

    # Проверка эвристики DNS по готовой метке 'suspicious' в данных
    truth = dns["tags"].fillna("").str.contains("suspicious")
    pred = dns_scored.index.isin(dns_sus.index)
    tp = int((truth & pred).sum())
    print(f"\nСверка с меткой 'suspicious' из набора: найдено {tp} из {int(truth.sum())}, "
          f"ложных срабатываний {int((~truth & pred).sum())}")

    plot_top10(win_sus, dns_sus)
    print(f"\nГрафик: {OUT / 'top10_suspicious.png'}")


if __name__ == "__main__":
    main()
