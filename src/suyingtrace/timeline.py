# -*- coding: utf-8 -*-
r"""
SuyingTrace Section 6 全量时间线归一化（含日志层）。

输入：
  cases\<case>\manifest.csv
  cases\<case>\supplement\services.csv
  cases\<case>\supplement\tasks.csv
  cases\<case>\raw\...

输出：
  cases\<case>\timeline.csv（utf-8-sig，17 列，按 ts_utc 升序）

来源：autorun / service / scheduled_task / process / network / logon / account / service_install。
"""

from __future__ import annotations

import csv
import os
import re
import socket
from datetime import datetime, timedelta, timezone
from pathlib import Path

import psutil

from .signature import verify
from .evtx import parse_evtx

# 证据主机时区固定 UTC+08:00（手册约定），不取分析机的本地时区
LOCAL_TZ = timezone(timedelta(hours=8))

# timeline.csv 固定表头（Section 5 全量版：17 列，后 7 列留给 Section 6 事件层）
TIMELINE_COLUMNS = [
    "ts_utc",
    "ts_local",
    "tz",
    "host",
    "user",
    "category",
    "action",
    "object",
    "detail",
    "evidence_ref",
    "event_id",
    "channel",
    "account",
    "logon_type",
    "src_ip",
    "confidence",
    "needs_review",
]

# 判定为“自启动键”的注册表路径后缀（全部转小写比较）
AUTORUN_KEY_SUFFIXES = (
    r"\run",
    r"\runonce",
    r"\runonceex",
    r"\runservices",
    r"\runservicesonce",
    r"\policies\explorer\run",
    r"\windows\load",
    r"\windows\run",
)

# 进程/自启动项同一个 exe 只做一次签名校验，避免重复调用 WinVerifyTrust
_SIGNATURE_CACHE: dict[str, str] = {}

# psutil 的 LISTEN 统一写成手册要求的 LISTENING，其余标准英文状态原样保留
_NETWORK_STATE_MAP = {
    "LISTEN": "LISTENING",
    "ESTABLISHED": "ESTABLISHED",
}


def _signature_status(path: str) -> str:
    """调用 signature.verify() 取签名状态；异常或空路径都回退为 unknown。"""
    if not path:
        return "unknown"
    key = os.path.normcase(os.path.abspath(os.path.expandvars(path)))
    if key in _SIGNATURE_CACHE:
        return _SIGNATURE_CACHE[key]
    try:
        result = verify(path) or {}
        status = str(result.get("status", "unknown"))
    except Exception:
        status = "unknown"
    _SIGNATURE_CACHE[key] = status
    return status


def _is_autorun_key(key_path: str) -> bool:
    """只把 Run/RunOnce 等自启动键当作 autorun，排除 StartupApproved 这类元数据。"""
    key = (key_path or "").strip().rstrip("\\").lower()
    if "\\startupapproved\\" in key:
        return False
    return key.endswith(AUTORUN_KEY_SUFFIXES)


def _extract_executable(data: str, value_name: str, key_path: str) -> str:
    """从注册表数据里取出可执行文件路径，展开环境变量。"""
    text = (data or "").strip()
    if not text:
        return ""

    # Winlogon Userinit 可能是 "userinit.exe,xxx" 的逗号分隔形式
    if key_path.lower().rstrip("\\").endswith(r"\winlogon") and value_name.lower() == "userinit":
        text = text.split(",", 1)[0].strip()

    if text.startswith('"'):
        end = text.find('"', 1)
        exe = text[1:end] if end != -1 else text[1:]
    else:
        # 优先匹配带扩展名的路径，兼容无引号但路径中含空格的情况
        matched = re.match(
            r"^(.+?\.(?:exe|com|bat|cmd|scr|ps1))(?=\s|,|$)",
            text,
            re.IGNORECASE,
        )
        exe = matched.group(1) if matched else text.split()[0]

    exe = exe.strip().strip('"').rstrip(",")
    exe = os.path.expandvars(exe)

    # 裸文件名（如 explorer.exe）尝试在 Windows / System32 下找
    if exe and not os.path.isabs(exe):
        windir = os.environ.get("WINDIR", r"C:\Windows")
        for base in (windir, os.path.join(windir, "System32")):
            candidate = os.path.join(base, exe)
            if os.path.isfile(candidate):
                exe = candidate
                break
    return exe


def _one_line(text: str) -> str:
    """把 detail 里的换行/制表符压成空格，避免 CSV 物理行号错位。"""
    return re.sub(r"\s+", " ", text or "").strip()


def _format_utc(dt: datetime | None) -> str:
    """转成手册要求的 UTC 格式 YYYY-MM-DDTHH:MM:SSZ。"""
    if dt is None:
        return ""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_utc(text: str) -> datetime | None:
    """解析 manifest/时间字符串；解析失败返回 None，不抛异常。"""
    try:
        dt = datetime.fromisoformat((text or "").strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _parse_tz_label(label: str):
    """把 "UTC+08:00" 解析成 timezone；解析不出来返回 None。"""
    m = re.match(r"^UTC([+-])(\d{2}):?(\d{2})$", (label or "").strip())
    if not m:
        return None
    sign = -1 if m.group(1) == "-" else 1
    minutes = int(m.group(2)) * 60 + int(m.group(3))
    return timezone(sign * timedelta(minutes=minutes))


def _to_local_time(ts_utc: str, fallback_tz: str) -> tuple[str, str]:
    """把 UTC 转成证据主机本地时间，默认 UTC+08:00，不跟随分析机时区。

    早期版本写的是 dt.astimezone()，取的是「跑这个工具的那台机器」的时区。
    换一台机器重跑同一个 case，ts_local 会整体漂移，而 tz 列还照着旧机器
    写，等于把时间证据改了。现在优先用采集时记下的 tz（manifest 里的
    meta['tz']），取不到再退回 UTC+8。
    """
    dt = _parse_utc(ts_utc)
    if dt is None:
        return "", fallback_tz or "UTC+08:00"
    tz_obj = _parse_tz_label(fallback_tz) or LOCAL_TZ
    local = dt.astimezone(tz_obj)
    label = local.strftime("%z")
    tz = f"UTC{label[:3]}:{label[3:]}" if len(label) == 5 else "UTC+08:00"
    return local.strftime("%Y-%m-%d %H:%M:%S"), tz


def _base_row(meta: dict, category: str, action: str, obj: str, detail: str,
              evidence_ref: str, ts_utc: str) -> dict:
    """构造一行 17 列的 timeline 记录，日志层保留字段先全部留空。"""
    ts_local, tz = _to_local_time(ts_utc, meta.get("tz", ""))
    return {
        "ts_utc": ts_utc,
        "ts_local": ts_local,
        "tz": tz,
        "host": meta.get("host", ""),
        "user": meta.get("user", ""),
        "category": category,
        "action": action,
        "object": obj,
        "detail": detail,
        "evidence_ref": evidence_ref,
        "event_id": "",
        "channel": "",
        "account": "",
        "logon_type": "",
        "src_ip": "",
        "confidence": "",
        "needs_review": "",
    }


def _ref_path(rel_path: str) -> str:
    """证据引用统一用正斜杠相对路径，方便按路径直接找到原始文件。"""
    return str(rel_path).replace("\\", "/").lstrip("./")


def _format_endpoint(addr) -> str:
    """把 psutil 的 (ip, port) 格式化为 ip:port 或 [IPv6]:port。"""
    if not addr:
        return ""
    ip, port = addr.ip, addr.port
    if ":" in ip and not ip.startswith("["):
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def _iter_csv_rows(csv_path: Path):
    """按 Excel 行号口径迭代 CSV：表头是第 1 行，第一条数据是第 2 行。"""
    with open(csv_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for line_no, row in enumerate(reader, start=2):
            yield line_no, row


def _read_manifest(case_dir: Path) -> list[tuple[int, dict]]:
    """读取 manifest.csv，返回 [(Excel 行号, 行字典), ...]。"""
    manifest_path = case_dir / "manifest.csv"
    rows: list[tuple[int, dict]] = []
    with open(manifest_path, "r", encoding="utf-8-sig", newline="") as f:
        for line_no, row in enumerate(csv.DictReader(f), start=2):
            rows.append((line_no, row))
    return rows


def _build_autorun_rows(case_dir: Path, manifest_rows: list[tuple[int, dict]],
                        meta: dict, rows: list[dict]) -> None:
    """autorun：读取 manifest 中 WindowsAutoRun 的注册表 CSV 与启动目录 CSV。"""
    for _, mrow in manifest_rows:
        if (mrow.get("status") or "").strip() != "ok":
            continue
        if (mrow.get("artifact") or "").strip() != "WindowsAutoRun":
            continue
        source_type = (mrow.get("source_type") or "").strip()
        if source_type not in ("REGISTRY_KEY", "REGISTRY_VALUE", "PATH"):
            continue

        stored_path = (mrow.get("stored_path") or "").strip()
        if not stored_path:
            continue
        raw_path = Path(stored_path)
        if not raw_path.is_absolute():
            raw_path = case_dir / raw_path
        if not raw_path.is_file():
            continue

        row_start = _format_utc(_parse_utc(mrow.get("start_utc", "")) or _parse_utc(meta["start_utc"]))
        ts_utc = row_start or meta["start_utc"]
        for raw_line, raw in _iter_csv_rows(raw_path):
            evidence_ref = f"{_ref_path(stored_path)}#L{raw_line}"
            if source_type == "PATH":
                file_path = (raw.get("路径") or "").strip()
                if not file_path:
                    continue
                # 启动目录里的 desktop.ini / Thumbs.db 只是文件夹元数据，不算启动程序
                if os.path.basename(file_path).lower() in ("desktop.ini", "thumbs.db"):
                    continue
                sig_status = _signature_status(file_path)
                rows.append(_base_row(
                    meta,
                    "autorun",
                    "启动目录文件",
                    os.path.basename(file_path),
                    f"path={file_path}; signature={sig_status}",
                    evidence_ref,
                    ts_utc,
                ))
                continue

            key_path = (raw.get("键路径") or "").strip()
            value_name = (raw.get("值名") or "").strip()
            value_data = (raw.get("数据") or "").strip()
            if not _is_autorun_key(key_path) or not value_data:
                continue
            exe_path = _extract_executable(value_data, value_name, key_path)
            sig_status = _signature_status(exe_path)
            rows.append(_base_row(
                meta,
                "autorun",
                "Run键自启动",
                value_name or "(默认)",
                f"path={exe_path}; signature={sig_status}",
                evidence_ref,
                ts_utc,
            ))


def _build_service_rows(case_dir: Path, meta: dict, rows: list[dict]) -> None:
    """service：读取 supplement/services.csv，只做时间线条目，不在这一层判定。"""
    services_path = case_dir / "supplement" / "services.csv"
    if not services_path.is_file():
        return
    for line_no, row in _iter_csv_rows(services_path):
        if (row.get("status") or "").strip() != "ok":
            continue
        name = (row.get("name") or "").strip()
        start = (row.get("start") or "").strip()
        image_path = (row.get("image_path") or "").strip()
        rows.append(_base_row(
            meta,
            "service",
            "服务配置",
            name,
            f"Start={start} ImagePath={image_path}",
            f"supplement/services.csv#L{line_no}",
            meta["start_utc"],
        ))


def _build_task_rows(case_dir: Path, meta: dict, rows: list[dict]) -> None:
    """scheduled_task：时间取任务 XML 文件 mtime，并在 detail 里注明不是执行时间。"""
    tasks_path = case_dir / "supplement" / "tasks.csv"
    if not tasks_path.is_file():
        return
    for line_no, row in _iter_csv_rows(tasks_path):
        if (row.get("status") or "").strip() != "ok":
            continue
        task_name = (row.get("task_name") or "").strip()
        file_path = (row.get("file_path") or "").strip()
        command = _one_line(row.get("command") or "")
        arguments = _one_line(row.get("arguments") or "")
        user_id = _one_line(row.get("user_id") or "")
        run_level = _one_line(row.get("run_level") or "")
        trigger = _one_line(row.get("trigger_summary") or "")

        ts_utc = meta["start_utc"]
        if file_path:
            raw_task = case_dir / "raw" / "tasks" / file_path.replace("\\", "/")
            if raw_task.is_file():
                ts_utc = _format_utc(
                    datetime.fromtimestamp(raw_task.stat().st_mtime, tz=timezone.utc)
                )

        detail = (
            f"任务定义修改时间，非执行时间；command={command}; "
            f"arguments={arguments}; user_id={user_id}; "
            f"run_level={run_level}; trigger={trigger}"
        )
        rows.append(_base_row(
            meta,
            "scheduled_task",
            "任务动作",
            task_name,
            detail,
            f"supplement/tasks.csv#L{line_no}",
            ts_utc,
        ))


def _build_process_rows(meta: dict, rows: list[dict]) -> dict[int, str]:
    """process：psutil 取当前进程；exe/cmdline 无权限时写空串，仍保留进程行。"""
    pid_names: dict[int, str] = {}
    for proc in psutil.process_iter(["pid", "ppid", "name"]):
        try:
            pid = int(proc.info.get("pid"))
            name = proc.info.get("name") or ""
            ppid = proc.info.get("ppid")
            if ppid is None:
                ppid = proc.ppid()
            create_ts = proc.create_time()
        except (psutil.NoSuchProcess, psutil.AccessDenied,
                psutil.ZombieProcess, OSError, TypeError, ValueError):
            continue

        pid_names[pid] = name
        try:
            exe = proc.exe() or ""
        except (psutil.NoSuchProcess, psutil.AccessDenied,
                psutil.ZombieProcess, OSError):
            exe = ""
        try:
            cmdline = _one_line(" ".join(proc.cmdline() or []))
        except (psutil.NoSuchProcess, psutil.AccessDenied,
                psutil.ZombieProcess, OSError):
            cmdline = ""

        ts_utc = _format_utc(datetime.fromtimestamp(create_ts, tz=timezone.utc))
        sig_status = _signature_status(exe)
        detail = (
            f"pid={pid}; ppid={ppid}; exe={_one_line(exe)}; "
            f"cmdline={cmdline}; signature={sig_status}"
        )
        rows.append(_base_row(
            meta,
            "process",
            "进程快照",
            name or f"pid={pid}",
            detail,
            "unknown#L0",
            ts_utc,
        ))
    return pid_names


def _build_network_rows(meta: dict, pid_names: dict[int, str],
                        snapshot_utc: str, rows: list[dict]) -> None:
    """network：psutil 取当前连接；无 pid 的连接跳过，不解析 netstat 文本。"""
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError):
        connections = []

    for conn in connections:
        pid = conn.pid
        if pid is None:
            continue
        try:
            local = _format_endpoint(conn.laddr)
            remote = _format_endpoint(conn.raddr)
        except Exception:
            continue
        if not local and not remote:
            continue

        if conn.type == socket.SOCK_STREAM:
            proto = "TCP"
        elif conn.type == socket.SOCK_DGRAM:
            proto = "UDP"
        else:
            proto = "OTHER"
        raw_state = (conn.status or "").upper()
        state = _NETWORK_STATE_MAP.get(raw_state, raw_state)
        obj = pid_names.get(pid) or f"pid={pid}"

        rows.append(_base_row(
            meta,
            "network",
            "网络连接",
            obj,
            f"pid={pid}; proto={proto}; local={local}; remote={remote}; state={state}",
            "unknown#L0",
            snapshot_utc,
        ))


def _logon_detail(row: dict, failed: bool) -> str:
    """拼 logon 事件的 detail；失败登录额外带 Status / SubStatus。"""
    text = (
        f"account={row.get('account', '')}; "
        f"logon_type={row.get('logon_type', '')}; "
        f"src_ip={row.get('src_ip', '')}; "
        f"subject_user={row.get('subject_user', '')}"
    )
    if failed:
        text += (
            f"; status={row.get('status', '')}; "
            f"sub_status={row.get('sub_status', '')}"
        )
    return text


def _build_evtx_rows(case_dir: Path, meta: dict, rows: list[dict]) -> None:
    """logon / account / service_install：读取 raw/Security.evtx 和 raw/System.evtx。"""
    security_path = case_dir / "raw" / "Security.evtx"
    if security_path.is_file():
        for ev in parse_evtx(security_path, "Security"):
            event_id = str(ev.get("event_id", ""))
            account = ev.get("account", "")
            if event_id == "4624":
                category, action, detail = "logon", "登录成功", _logon_detail(ev, False)
            elif event_id == "4625":
                category, action, detail = "logon", "登录失败", _logon_detail(ev, True)
            elif event_id == "4720":
                category, action = "account", "新建账号"
                detail = (
                    f"account={account}; "
                    f"subject_user={ev.get('subject_user', '')}"
                )
            else:
                continue
            row = _base_row(
                meta,
                category,
                action,
                account or "(未知账号)",
                detail,
                f"raw/Security.evtx#EventRecordID={ev.get('raw_record_id', '')}",
                ev.get("ts_utc", ""),
            )
            row["event_id"] = event_id
            row["channel"] = "Security"
            row["account"] = account
            if category == "logon":
                row["logon_type"] = ev.get("logon_type", "")
                row["src_ip"] = ev.get("src_ip", "")
            rows.append(row)

    system_path = case_dir / "raw" / "System.evtx"
    if system_path.is_file():
        for ev in parse_evtx(system_path, "System"):
            if str(ev.get("event_id", "")) != "7045":
                continue
            service_name = ev.get("service_name", "")
            detail = (
                f"service_name={service_name}; "
                f"image_path={ev.get('image_path', '')}; "
                f"service_type={ev.get('service_type', '')}; "
                f"start_type={ev.get('start_type', '')}; "
                f"account_name={ev.get('account_name', '')}"
            )
            row = _base_row(
                meta,
                "service_install",
                "安装服务",
                service_name or "(未知服务)",
                detail,
                f"raw/System.evtx#EventRecordID={ev.get('raw_record_id', '')}",
                ev.get("ts_utc", ""),
            )
            row["event_id"] = "7045"
            row["channel"] = "System"
            row["account"] = ev.get("account", "")
            rows.append(row)


def build_timeline_rows(case_dir: Path) -> list[dict]:
    """读取 manifest / supplement / raw 和当前系统状态，生成全量 timeline 行。"""
    manifest_path = case_dir / "manifest.csv"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"找不到 manifest.csv：{manifest_path}")

    manifest_rows = _read_manifest(case_dir)
    now_utc = _format_utc(datetime.now(timezone.utc))
    if manifest_rows:
        first = manifest_rows[0][1]
        start_dt = _parse_utc(first.get("start_utc", ""))
        meta = {
            "start_utc": _format_utc(start_dt) if start_dt else now_utc,
            "tz": (first.get("tz") or "").strip(),
            "host": (first.get("host") or "").strip(),
            "user": (first.get("collector_user") or "").strip(),
        }
    else:
        meta = {"start_utc": now_utc, "tz": "", "host": "", "user": ""}

    rows: list[dict] = []
    _build_autorun_rows(case_dir, manifest_rows, meta, rows)
    _build_service_rows(case_dir, meta, rows)
    _build_task_rows(case_dir, meta, rows)
    pid_names = _build_process_rows(meta, rows)
    _build_network_rows(meta, pid_names, now_utc, rows)
    _build_evtx_rows(case_dir, meta, rows)

    # 按 UTC 升序；同一秒保持解析顺序（Python sort 稳定）
    rows.sort(key=lambda r: r["ts_utc"])
    return rows


def run_timeline(case_arg: str) -> int:
    """timeline 子命令入口。"""
    case_dir = Path(case_arg)
    manifest_path = case_dir / "manifest.csv"

    if not case_dir.is_dir():
        print(f"[错误] case 目录不存在：{case_dir}")
        return 2
    if not manifest_path.is_file():
        print(f"[错误] 找不到 manifest.csv：{manifest_path}")
        return 2

    rows = build_timeline_rows(case_dir)
    out_path = case_dir / "timeline.csv"

    with open(out_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=TIMELINE_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)

    counts: dict[str, int] = {}
    for r in rows:
        counts[r["category"]] = counts.get(r["category"], 0) + 1

    print(f"时间线文件：{out_path}")
    print(f"timeline 行数：{len(rows)}")
    for category in (
        "autorun", "service", "scheduled_task", "process", "network",
        "logon", "account", "service_install",
    ):
        print(f"  {category:<14} {counts.get(category, 0)}")
    return 0
