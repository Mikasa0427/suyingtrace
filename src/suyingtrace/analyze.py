# -*- coding: utf-8 -*-
r"""Section 7 研判：R1 / R2 / R3。

用法：
    python -m suyingtrace analyze --case cases\s1

输入（cases\<case>\）：
    timeline.csv、manifest.csv
    supplement\services.csv（R3 数据源，R1 引用 manifest 行）
    supplement\tasks.csv（R2 数据源）
    raw\tasks\<任务名>（R2 原始 XML，可选）

输出（cases\<case>\）：
    findings.csv：finding_id, rule_id, confidence, needs_review, object,
                  ts_utc, evidence_refs, reason, how_to_verify
    leads.csv：lead_id, rule_id, object, condition_met, needs_review,
               note, evidence_refs, ts_utc
    evidence_refs 为 JSON 数组字符串（UTF-8-SIG CSV）。
"""

from __future__ import annotations

import csv
import json
import ntpath
import os
import re
from datetime import datetime, timedelta
from pathlib import Path

FINDING_COLUMNS = [
    "finding_id",
    "rule_id",
    "confidence",
    "needs_review",
    "object",
    "ts_utc",
    "evidence_refs",
    "reason",
    "how_to_verify",
]

LEAD_COLUMNS = [
    "lead_id",
    "rule_id",
    "object",
    "condition_met",
    "needs_review",
    "note",
    "evidence_refs",
    "ts_utc",
]

_CONF_ORDER = {"高": 0, "中": 1, "低": 2}
_VAR_RE = re.compile(r"%([^%]+)%")
_SIG_RE = re.compile(r"signature=([A-Za-z]+)", re.IGNORECASE)
_SIG_VALUES = ("valid", "unsigned", "invalid", "unknown")


# ---------------------------------------------------------------------------
# 通用工具
# ---------------------------------------------------------------------------

def _json_refs(refs: list[str]) -> str:
    """把引用列表编码为 JSON 数组字符串。"""
    return json.dumps(refs, ensure_ascii=False, separators=(",", ":"))


def _norm_ref(ref: str) -> str:
    """规范化 evidence_ref 或 stored_path，便于与 manifest 匹配。"""
    return (ref or "").strip().replace("\\", "/").lower()


def _iter_csv_rows(path: Path):
    """逐行读 CSV；行号按 Excel 口径，表头是第 1 行。"""
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for line_no, row in enumerate(reader, start=2):
            yield line_no, row


def _read_timeline(case_dir: Path) -> list[dict]:
    rows: list[dict] = []
    for line_no, row in _iter_csv_rows(case_dir / "timeline.csv"):
        item = dict(row)
        item["_line"] = line_no
        rows.append(item)
    return rows


def _load_manifest_map(case_dir: Path) -> dict[str, str]:
    """stored_path 规范化后 -> manifest.csv#L<行号>。"""
    manifest_path = case_dir / "manifest.csv"
    mapping: dict[str, str] = {}
    if not manifest_path.is_file():
        return mapping
    for line_no, row in _iter_csv_rows(manifest_path):
        stored = _norm_ref(row.get("stored_path") or "")
        if stored and stored not in mapping:
            mapping[stored] = f"manifest.csv#L{line_no}"
    return mapping


def _manifest_ref_for(evidence_ref: str, manifest_map: dict[str, str]) -> str:
    """把 timeline 的 evidence_ref 映射为 manifest.csv#L<行号>。"""
    file_part = _norm_ref((evidence_ref or "").split("#", 1)[0])
    return manifest_map.get(file_part, "")


def _expand_vars(text: str) -> str:
    """展开 %VAR% 形式的环境变量（不区分大小写）；找不到时保留原样。"""
    env_lower = {key.lower(): value for key, value in os.environ.items()}

    def repl(match: re.Match[str]) -> str:
        name = match.group(1).lower()
        return env_lower.get(name, match.group(0))

    return _VAR_RE.sub(repl, text or "")


def _normalize_path(raw: str) -> str:
    """展开变量、去引号、统一反斜杠、规范路径并转小写。"""
    text = (raw or "").strip().strip('"').strip("'")
    if not text:
        return ""
    text = _expand_vars(text).replace("/", "\\")
    low = text.lower()
    system_root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    if low.startswith("\\systemroot\\"):
        text = system_root + text[len("\\systemroot"):]
    elif low.startswith("system32\\"):
        text = system_root + "\\" + text
    try:
        text = ntpath.normpath(text)
    except (TypeError, ValueError):
        pass
    return text.rstrip("\\").lower()


def _extract_executable(raw: str) -> str:
    """从 ImagePath / 命令行中取可执行文件路径，保留原始大小写。"""
    text = (raw or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        exe = text[1:end] if end != -1 else text.strip('"')
    else:
        matched = re.search(r"\.exe\b", text, re.IGNORECASE)
        if matched:
            exe = text[: matched.end()]
        else:
            parts = text.split()
            exe = parts[0] if parts else text
    exe = _expand_vars(exe).strip().strip('"').strip("'")
    return exe.replace("/", "\\")


def _basename_lower(path: str) -> str:
    return ntpath.basename((path or "").replace("/", "\\")).lower()


# ---------------------------------------------------------------------------
# R1：可写目录 + 无有效签名
# ---------------------------------------------------------------------------

def _writable_roots() -> list[tuple[str, str]]:
    """返回 [(规范化目录, 展示名)]；最长目录优先匹配。"""
    raw_roots: list[tuple[str, str]] = []
    for var, label in (
        ("TEMP", "%TEMP%"),
        ("TMP", "%TMP%"),
        ("APPDATA", "%APPDATA%"),
        ("LOCALAPPDATA", "%LOCALAPPDATA%"),
        ("PUBLIC", "%PUBLIC%"),
    ):
        value = os.environ.get(var)
        if value:
            raw_roots.append((value, label))
    user_profile = os.environ.get("USERPROFILE")
    if user_profile:
        raw_roots.append((os.path.join(user_profile, "Downloads"), r"%USERPROFILE%\Downloads"))
    public_dir = os.environ.get("PUBLIC")
    if public_dir:
        raw_roots.append((os.path.join(public_dir, "Downloads"), r"%PUBLIC%\Downloads"))

    roots: list[tuple[str, str]] = []
    seen: set[str] = set()
    for value, label in raw_roots:
        norm = _normalize_path(value)
        if norm and norm not in seen:
            seen.add(norm)
            roots.append((norm, label))
    roots.sort(key=lambda item: len(item[0]), reverse=True)
    return roots


def _is_under(path: str, root: str) -> bool:
    return bool(path) and bool(root) and (path == root or path.startswith(root + "\\"))


def _match_writable_root(exe_path: str) -> tuple[bool, str]:
    """条件 A：返回 (是否位于可写目录, 命中的目录展示名)。"""
    norm = _normalize_path(exe_path)
    if not norm:
        return False, ""
    for root, label in _writable_roots():
        if _is_under(norm, root):
            return True, label
    return False, ""


def _display_path(exe_path: str) -> str:
    """把绝对路径缩写为 %APPDATA% 这类形式，便于写入 reason。"""
    raw = (exe_path or "").strip().strip('"').strip("'")
    if not raw:
        return ""
    raw_win = raw.replace("/", "\\")
    norm = _normalize_path(raw_win)
    mappings = [
        ("%LOCALAPPDATA%", os.environ.get("LOCALAPPDATA")),
        ("%APPDATA%", os.environ.get("APPDATA")),
        ("%TEMP%", os.environ.get("TEMP")),
        ("%TMP%", os.environ.get("TMP")),
        ("%PUBLIC%", os.environ.get("PUBLIC")),
        ("%USERPROFILE%", os.environ.get("USERPROFILE")),
        ("%ProgramFiles(x86)%", os.environ.get("ProgramFiles(x86)")),
        ("%ProgramFiles%", os.environ.get("ProgramFiles")),
        ("%SystemRoot%", os.environ.get("SystemRoot") or os.environ.get("windir")),
    ]
    prepared: list[tuple[int, str, str]] = []
    for label, root in mappings:
        root_norm = _normalize_path(root or "")
        if root_norm:
            prepared.append((len(root_norm), label, root_norm))
    prepared.sort(key=lambda item: item[0], reverse=True)
    for length, label, root_norm in prepared:
        if norm == root_norm:
            return label
        if norm.startswith(root_norm + "\\"):
            return label + raw_win[length:]
    return raw_win


def _detail_fields(detail: str) -> dict[str, str]:
    """解析 timeline detail 中的常见字段。"""
    text = detail or ""
    fields: dict[str, str] = {}

    matched = re.search(r"(?:^|;\s*)path=(.*?);\s*signature=([A-Za-z]+)", text)
    if matched:
        fields["path"] = matched.group(1).strip()
        fields["signature"] = matched.group(2).strip().lower()
    else:
        matched = re.search(r"(?:^|;\s*)path=(.*?)(?:;\s*|$)", text)
        if matched:
            fields["path"] = matched.group(1).strip()

    matched = re.search(r"ImagePath=(.*)$", text)
    if matched:
        fields["image_path"] = matched.group(1).strip()

    matched = re.search(r"command=(.*?);", text)
    if matched:
        fields["command"] = matched.group(1).strip()

    sig = _SIG_RE.search(text)
    if sig:
        fields["signature"] = sig.group(1).strip().lower()
    return fields


def _collect_signature_lookup(
    timeline_rows: list[dict],
) -> tuple[dict[str, str], dict[str, str]]:
    """收集已有显式签名记录：精确路径表 + 唯一同名 exe 表。

    服务/计划任务行若没有随行 signature，可按同路径，或当 basename 在所有
    显式签名记录中只对应一个状态时复用；找不到或同名状态冲突则按 unknown。
    """
    by_path: dict[str, str] = {}
    name_statuses: dict[str, set[str]] = {}

    for row in timeline_rows:
        category = (row.get("category") or "").strip()
        if category not in ("autorun", "process", "service", "scheduled_task"):
            continue
        detail = row.get("detail") or ""
        if "signature=" not in detail.lower():
            continue
        sig = _SIG_RE.search(detail)
        if not sig:
            continue
        status = sig.group(1).strip().lower()
        if status not in _SIG_VALUES:
            continue
        fields = _detail_fields(detail)
        if category == "autorun":
            raw_path = fields.get("path", "")
        elif category == "process":
            matched = re.search(r"(?:^|;\s*)exe=(.*?);", detail)
            raw_path = matched.group(1).strip() if matched else ""
        elif category == "service":
            raw_path = fields.get("image_path", "")
        else:
            raw_path = fields.get("command", "")
        if not raw_path:
            continue
        exe = _extract_executable(raw_path) if category != "autorun" else raw_path
        norm = _normalize_path(exe)
        if not norm:
            continue
        by_path[norm] = status
        name = _basename_lower(norm)
        if name:
            name_statuses.setdefault(name, set()).add(status)

    by_name = {
        name: next(iter(statuses))
        for name, statuses in name_statuses.items()
        if len(statuses) == 1
    }
    return by_path, by_name


def _resolve_signature(
    exe_path: str,
    explicit: str,
    sig_by_path: dict[str, str],
    sig_by_name: dict[str, str],
) -> str:
    status = (explicit or "").strip().lower()
    if status in _SIG_VALUES:
        return status
    norm = _normalize_path(exe_path)
    if norm and norm in sig_by_path:
        return sig_by_path[norm]
    name = _basename_lower(exe_path)
    if name and name in sig_by_name:
        return sig_by_name[name]
    return "unknown"


def _r1_classify(exe_path: str, sig_status: str) -> dict:
    """R1 纯判定，供正式分析与自测复用。"""
    status = (sig_status or "unknown").strip().lower()
    if status not in _SIG_VALUES:
        status = "unknown"
    cond_a, dir_label = _match_writable_root(exe_path)
    cond_b = status in ("unsigned", "invalid")

    if status == "unknown":
        return {
            "kind": "lead",
            "condition_met": "B_unknown",
            "note": "签名无法判定，不作为无签名处理",
            "cond_a": cond_a,
            "dir_label": dir_label,
            "status": status,
        }
    if cond_a and cond_b:
        return {
            "kind": "finding",
            "condition_met": "",
            "note": "",
            "cond_a": cond_a,
            "dir_label": dir_label,
            "status": status,
        }
    if cond_a and not cond_b:
        return {
            "kind": "lead",
            "condition_met": "A_only",
            "note": f"路径位于用户可写目录，但签名为 {status}",
            "cond_a": cond_a,
            "dir_label": dir_label,
            "status": status,
        }
    if cond_b and not cond_a:
        return {
            "kind": "lead",
            "condition_met": "B_only",
            "note": f"签名状态为 {status}，但路径不在用户可写目录",
            "cond_a": cond_a,
            "dir_label": dir_label,
            "status": status,
        }
    return {
        "kind": "none",
        "condition_met": "",
        "note": "",
        "cond_a": cond_a,
        "dir_label": dir_label,
        "status": status,
    }


def _r1_reason(obj: str, display_path: str, dir_label: str, status: str) -> str:
    return (
        f"{obj} 指向 {display_path}，位于用户可写目录 {dir_label}；"
        f"文件无有效数字签名（status={status}）"
    )


def _r1_how_to_verify(obj: str, category: str, exe_path: str, display_path: str, status: str) -> str:
    if category == "service":
        return (
            f"1) 管理员 PowerShell 执行 sc.exe qc {obj}，看 BINARY_PATH_NAME 是否为 {display_path}；"
            f"2) 打开 regedit 查看 HKLM\\SYSTEM\\CurrentControlSet\\Services\\{obj} 的 Start 与 ImagePath；"
            f"3) 确认路径位于用户可写目录，且 sigtest 显示 status={status}。"
        )
    return (
        f"1) 打开 regedit，定位 HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
        f"（或 RunOnce 等自启动键），看值名 {obj} 的数据；"
        f"2) 确认数据指向 {display_path}，且路径在用户可写目录；"
        f"3) 运行 python -m suyingtrace sigtest \"{exe_path}\"，确认 status={status}。"
    )


def _build_r1(
    timeline_rows: list[dict],
    manifest_map: dict[str, str],
) -> tuple[list[dict], list[dict]]:
    findings: list[dict] = []
    leads: list[dict] = []
    sig_by_path, sig_by_name = _collect_signature_lookup(timeline_rows)

    for row in timeline_rows:
        category = (row.get("category") or "").strip()
        if category not in ("autorun", "service", "scheduled_task"):
            continue
        detail = row.get("detail") or ""

        # 当前 timeline 只有 autorun/process 带显式 signature；
        # service 允许同路径/唯一同名回退；scheduled_task 仅在带显式签名时纳入 R1。
        if category == "scheduled_task" and "signature=" not in detail.lower():
            continue

        fields = _detail_fields(detail)
        explicit = fields.get("signature", "")
        if category == "autorun":
            exe_path = fields.get("path", "")
        elif category == "service":
            exe_path = _extract_executable(fields.get("image_path", ""))
        else:
            exe_path = _extract_executable(fields.get("command", ""))

        exe_path = (exe_path or "").strip().strip('"').strip("'")
        if not exe_path:
            continue

        if category in ("service", "scheduled_task") and explicit not in _SIG_VALUES:
            # 服务/任务行没带签名时，只有路径先命中条件 A 才继续；
            # 否则连 unknown 都无从谈起，不能把每条系统服务都写成 B_unknown。
            hit_a, _ = _match_writable_root(exe_path)
            if not hit_a:
                continue
            status = _resolve_signature(exe_path, "", sig_by_path, sig_by_name)
        elif category in ("service", "scheduled_task"):
            status = explicit
        else:
            status = explicit if explicit in _SIG_VALUES else "unknown"

        obj = (row.get("object") or "").strip()
        ts_utc = (row.get("ts_utc") or "").strip()

        refs = [f"timeline.csv#L{row['_line']}"]
        manifest_ref = _manifest_ref_for(row.get("evidence_ref") or "", manifest_map)
        if manifest_ref and manifest_ref not in refs:
            refs.append(manifest_ref)
        evidence_refs = _json_refs(refs)

        judged = _r1_classify(exe_path, status)
        if judged["kind"] == "none":
            continue

        if judged["kind"] == "finding":
            display = _display_path(exe_path)
            findings.append(
                {
                    "finding_id": "",
                    "rule_id": "R1",
                    "confidence": "中",
                    "needs_review": "Y",
                    "object": obj,
                    "ts_utc": ts_utc,
                    "evidence_refs": evidence_refs,
                    "reason": _r1_reason(obj, display, judged["dir_label"], status),
                    "how_to_verify": _r1_how_to_verify(obj, category, exe_path, display, status),
                }
            )
        else:
            leads.append(
                {
                    "lead_id": "",
                    "rule_id": "R1",
                    "object": obj,
                    "condition_met": judged["condition_met"],
                    "needs_review": "Y",
                    "note": judged["note"],
                    "evidence_refs": evidence_refs,
                    "ts_utc": ts_utc,
                }
            )
    return findings, leads


# ---------------------------------------------------------------------------
# R2：计划任务调用 powershell / pwsh + -enc / -encodedcommand
# ---------------------------------------------------------------------------

def _r2_match(command: str, arguments: str) -> tuple[bool, bool]:
    """返回 (是否命中 R2, 是否带 -w/-windowstyle hidden)。"""
    cmd = (command or "").strip().strip('"').strip("'")
    base = ntpath.basename(cmd.replace("/", "\\")).lower()
    if base.endswith(".exe"):
        base = base[:-4]
    if base not in ("powershell", "pwsh"):
        return False, False

    tokens: list[str] = []
    for token in re.findall(r'[^\s"]+', arguments or ""):
        tokens.append(token.strip('"').strip("'").lower())

    encoded = False
    for token in tokens:
        if token.startswith("-encoding"):
            continue  # 显式排除 -Encoding（如 -Encoding UTF8）
        if token in ("-enc", "-encodedcommand") or token.startswith("-encodedcommand"):
            encoded = True
            break
    if not encoded:
        return False, False

    hidden = False
    for idx, token in enumerate(tokens):
        if token in ("-w", "-windowstyle") and idx + 1 < len(tokens) and tokens[idx + 1] == "hidden":
            hidden = True
            break
        if token in ("-windowstyle:hidden", "-w:hidden"):
            hidden = True
            break
    return True, hidden


def _raw_task_arguments_line(case_dir: Path, raw_name: str) -> int | None:
    """返回 raw/tasks/<文件> 中 <Arguments> 所在行号；文件不存在返回 None。"""
    if not raw_name:
        return None
    raw_path = case_dir / "raw" / "tasks" / raw_name
    if not raw_path.is_file():
        return None
    data = raw_path.read_bytes()
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = data.decode("utf-16", errors="replace")
    elif b"\x00" in data[:200]:
        text = data.decode("utf-16-le", errors="replace")
    else:
        text = data.decode("utf-8-sig", errors="replace")
    for line_no, line in enumerate(text.splitlines(), start=1):
        if "<arguments" in line.lower():
            return line_no
    return 1


def _build_r2(
    case_dir: Path,
    timeline_rows: list[dict],
) -> list[dict]:
    findings: list[dict] = []
    tasks_path = case_dir / "supplement" / "tasks.csv"
    if not tasks_path.is_file():
        return findings

    for line_no, task in _iter_csv_rows(tasks_path):
        task_name = (task.get("task_name") or "").strip()
        command = (task.get("command") or "").strip()
        arguments = (task.get("arguments") or "").strip()
        matched, hidden = _r2_match(command, arguments)
        if not matched:
            continue

        refs = [f"supplement/tasks.csv#L{line_no}"]
        raw_name = (task.get("file_path") or "").strip()
        raw_line = _raw_task_arguments_line(case_dir, raw_name)
        if raw_line is not None:
            refs.append(f"raw/tasks/{raw_name}#L{raw_line}")

        ts_utc = ""
        target = f"supplement/tasks.csv#l{line_no}"
        for row in timeline_rows:
            if _norm_ref(row.get("evidence_ref") or "") == target:
                ts_utc = (row.get("ts_utc") or "").strip()
                break

        reason = (
            f"计划任务 {task_name} 调用 {command}，参数包含 -enc/-encodedcommand 编码命令"
        )
        if hidden:
            reason += "，并使用了 -w hidden"

        if raw_name:
            xml_hint = f"或打开 raw/tasks/{raw_name} 查看 <Arguments>"
        else:
            xml_hint = "或查看任务 XML 的 <Arguments>"
        how = (
            f"1) 打开任务计划程序，找到任务 {task_name} →「操作」页；"
            f"2) 查看「程序」与「参数」，{xml_hint}；"
            f"3) 确认程序为 powershell/pwsh，参数含 -enc 或 -encodedcommand。"
        )

        findings.append(
            {
                "finding_id": "",
                "rule_id": "R2",
                "confidence": "高",
                "needs_review": "Y",
                "object": task_name,
                "ts_utc": ts_utc,
                "evidence_refs": _json_refs(refs),
                "reason": reason,
                "how_to_verify": how,
            }
        )
    return findings


# ---------------------------------------------------------------------------
# R3：自动服务 + 路径不在系统目录 / Program Files
# ---------------------------------------------------------------------------

def _system_roots() -> list[str]:
    raw = [
        os.environ.get("SystemRoot") or os.environ.get("windir"),
        os.environ.get("ProgramFiles"),
        os.environ.get("ProgramFiles(x86)"),
    ]
    roots: list[str] = []
    for item in raw:
        norm = _normalize_path(item or "")
        if norm and norm not in roots:
            roots.append(norm)
    return roots


def _build_r3(
    case_dir: Path,
    timeline_rows: list[dict],
) -> list[dict]:
    findings: list[dict] = []
    services_path = case_dir / "supplement" / "services.csv"
    if not services_path.is_file():
        return findings

    install_rows: dict[str, dict] = {}
    for row in timeline_rows:
        if row.get("category") == "service_install":
            obj = (row.get("object") or "").strip()
            if obj:
                install_rows.setdefault(obj, row)

    manifest_start = ""
    manifest_path = case_dir / "manifest.csv"
    if manifest_path.is_file():
        for _, mrow in _iter_csv_rows(manifest_path):
            manifest_start = (mrow.get("start_utc") or "").strip()
            if manifest_start:
                break

    system_roots = _system_roots()
    for line_no, svc in _iter_csv_rows(services_path):
        name = (svc.get("name") or "").strip()
        stype = (svc.get("type") or "").strip()
        start = (svc.get("start") or "").strip()
        image_path = (svc.get("image_path") or "").strip()
        if not name or not start or not image_path:
            continue
        if start != "2":
            continue
        if stype in ("1", "2", ""):
            continue

        exe_path = _extract_executable(image_path)
        if not exe_path:
            continue
        exe_norm = _normalize_path(exe_path)
        if not exe_norm:
            continue
        if any(_is_under(exe_norm, root) for root in system_roots):
            continue

        target_ref = f"supplement/services.csv#l{line_no}"
        ts_utc = manifest_start
        for row in timeline_rows:
            if (row.get("category") == "service"
                    and (row.get("object") or "").strip() == name
                    and _norm_ref(row.get("evidence_ref") or "") == target_ref):
                ts_utc = (row.get("ts_utc") or "").strip() or manifest_start
                break

        refs = [f"supplement/services.csv#L{line_no}"]
        inst = install_rows.get(name)
        if inst is not None:
            refs.append(f"timeline.csv#L{inst['_line']}")

        reason = (
            f"服务 {name} 启动类型为自动，ImagePath 指向 {exe_path}，"
            f"不在系统目录或 Program Files 下"
        )
        how = (
            f"1) 管理员 PowerShell 执行 sc.exe qc {name}，看 START_TYPE 与 BINARY_PATH_NAME；"
            f"2) 打开 regedit 查看 HKLM\\SYSTEM\\CurrentControlSet\\Services\\{name} 的 Start 与 ImagePath；"
            f"3) 确认 Start=2，且 ImagePath 不在 Windows/Program Files 目录下。"
        )
        findings.append(
            {
                "finding_id": "",
                "rule_id": "R3",
                "confidence": "高",
                "needs_review": "Y",
                "object": name,
                "ts_utc": ts_utc,
                "evidence_refs": _json_refs(refs),
                "reason": reason,
                "how_to_verify": how,
            }
        )
    return findings

def _build_r6(timeline_rows: list[dict]) -> list[dict]:
    """R6：4720 建号即中置信，10 分钟内同账号 4624 只追加依据。"""
    findings: list[dict] = []

    def _ts(value: str):
        text = (value or "").strip()
        if not text:
            return None
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None

    created, logons = [], []
    for row in timeline_rows:
        eid = (row.get("event_id") or "").strip()
        if eid == "4720":
            created.append(row)
        elif eid == "4624":
            logons.append(row)

    for row in created:
        account = (row.get("account") or "").strip()
        t0 = _ts(row.get("ts_utc", ""))
        matched = re.search(r"subject_user=([^;]*)", row.get("detail") or "")
        subject = matched.group(1).strip() if matched else ""

        refs = [f"timeline.csv#L{row['_line']}"]
        raw_ref = (row.get("evidence_ref") or "").strip()
        if raw_ref and raw_ref.lower() != "unknown#l0":
            refs.append(raw_ref)

        reason = f"账号 {account or '(未知账号)'} 于 {row.get('ts_utc', '')} 被创建"
        if subject:
            reason += f"，创建者 {subject}"

        if t0 is not None:
            for logon in logons:
                if (logon.get("account") or "").strip() != account:
                    continue
                t1 = _ts(logon.get("ts_utc", ""))
                if t1 is not None and t0 < t1 <= t0 + timedelta(minutes=10):
                    reason += f"；10 分钟内同账号出现 4624（{logon.get('ts_utc', '')}）"
                    refs.append(f"timeline.csv#L{logon['_line']}")
                    break

        findings.append(
            {
                "rule_id": "R6",
                "confidence": "中",
                "needs_review": "Y",
                "object": account or (row.get("object") or "").strip(),
                "ts_utc": row.get("ts_utc", ""),
                "evidence_refs": _json_refs(refs),
                "reason": reason,
                "how_to_verify": "事件查看器 → Windows 日志 → 安全 → 筛选 4720 看「新帐户」与「主题」；再筛该账号 4624 看是否在 10 分钟内",
            }
        )
    return findings


def _build_r7(timeline_rows: list[dict]) -> list[dict]:
    """R7：5 分钟内 ≥3 次失败，随后 10 分钟内成功升为高。"""
    findings: list[dict] = []

    def _ts(value: str):
        text = (value or "").strip()
        if not text:
            return None
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None

    fails: dict[str, list[dict]] = {}
    oks: dict[str, list[dict]] = {}
    for row in timeline_rows:
        eid = (row.get("event_id") or "").strip()
        account = (row.get("account") or "").strip()
        if eid == "4625":
            if not account or account == "-" or account.endswith("$"):
                continue
            if _ts(row.get("ts_utc", "")) is None:
                continue
            fails.setdefault(account, []).append(row)
        elif eid == "4624":
            if not account or _ts(row.get("ts_utc", "")) is None:
                continue
            oks.setdefault(account, []).append(row)

    for account, rows in fails.items():
        rows.sort(key=lambda item: item.get("ts_utc", ""))
        i = 0
        while i < len(rows):
            start = _ts(rows[i]["ts_utc"])
            j = i
            while j + 1 < len(rows) and (_ts(rows[j + 1]["ts_utc"]) - start) <= timedelta(minutes=5):
                j += 1
            count = j - i + 1
            if count < 3:
                i += 1
                continue

            cluster = rows[i : j + 1]
            t0 = _ts(cluster[-1]["ts_utc"])
            refs = [f"timeline.csv#L{item['_line']}" for item in cluster]
            raw_ref = (cluster[-1].get("evidence_ref") or "").strip()
            if raw_ref and raw_ref.lower() != "unknown#l0":
                refs.append(raw_ref)

            reason = (
                f"账号 {account} 在 {cluster[0]['ts_utc']} ~ {cluster[-1]['ts_utc']} 的 5 分钟窗口内"
                f"连续 {count} 次登录失败"
            )
            confidence = "中"
            hit = None
            for item in oks.get(account, []):
                t1 = _ts(item["ts_utc"])
                if t1 is not None and t0 < t1 <= t0 + timedelta(minutes=10):
                    hit = item
                    break
            if hit is not None:
                confidence = "高"
                reason += f"；随后 10 分钟内登录成功（{hit['ts_utc']}）"
                refs.append(f"timeline.csv#L{hit['_line']}")

            findings.append(
                {
                    "rule_id": "R7",
                    "confidence": confidence,
                    "needs_review": "Y",
                    "object": account,
                    "ts_utc": cluster[0]["ts_utc"],
                    "evidence_refs": _json_refs(refs),
                    "reason": reason,
                    "how_to_verify": "事件查看器 → 安全日志 → 筛选 4625 看该账号这几次失败的时间，再筛 4624 看是否在 10 分钟内成功",
                }
            )
            i = j + 1

    return findings


def _r5_fields(detail: str) -> dict[str, str]:
    """把 detail 里的 key=value 拆成字典（值遇到 ; 为止）。"""
    out: dict[str, str] = {}
    for match in re.finditer(r"(\w+)=([^;]*)", detail or ""):
        out[match.group(1).lower()] = match.group(2).strip()
    return out


def _r5_remote_ip(remote: str) -> str:
    """从 remote 字段取 IP：兼容 1.2.3.4:80 与 [::1]:443。"""
    text = (remote or "").strip()
    if not text:
        return ""
    if text.startswith("["):
        end = text.find("]")
        return text[1:end] if end > 0 else ""
    return text.rsplit(":", 1)[0]


def _r5_is_loopback(remote: str) -> bool:
    ip = _r5_remote_ip(remote)
    if ip in ("", "127.0.0.1", "::1", "0.0.0.0", "::"):
        return True
    return ip.startswith("127.")


def _r5_temp_roots() -> list[str]:
    roots: list[str] = []
    for key in ("TEMP", "TMP"):
        value = os.environ.get(key)
        if not value:
            continue
        norm = _normalize_path(value)
        if norm and norm not in roots:
            roots.append(norm)
    return roots


def _build_r5(timeline_rows: list[dict]) -> tuple[list[dict], list[dict]]:
    """R5：临时目录进程 + 无有效签名 + 存在连接。"""
    findings: list[dict] = []
    leads: list[dict] = []
    temp_roots = _r5_temp_roots()

    procs: dict[str, list[tuple[dict, dict[str, str]]]] = {}
    conns: dict[str, list[tuple[dict, dict[str, str]]]] = {}
    for row in timeline_rows:
        category = (row.get("category") or "").strip()
        if category not in ("process", "network"):
            continue
        fields = _r5_fields(row.get("detail", ""))
        pid = fields.get("pid", "")
        if not pid:
            continue
        bucket = procs if category == "process" else conns
        bucket.setdefault(pid, []).append((row, fields))

    for pid, items in procs.items():
        row, fields = items[0]
        exe = (fields.get("exe") or "").strip()
        if not re.match(r"^[A-Za-z]:\\|^\\\\", exe):
            continue
        norm = _normalize_path(exe)
        if not any(norm == root or norm.startswith(root + "\\") for root in temp_roots):
            continue

        live = [
            (conn_row, conn_fields)
            for conn_row, conn_fields in conns.get(pid, [])
            if (conn_fields.get("state") or "").upper() in ("LISTENING", "ESTABLISHED")
        ]
        if not live:
            continue

        refs = [f"timeline.csv#L{row.get('_line', 0)}"]
        raw_ref = (row.get("evidence_ref") or "").strip()
        if raw_ref and raw_ref.lower() != "unknown#l0":
            refs.append(raw_ref)

        status = (fields.get("signature") or "").lower()
        if status not in ("unsigned", "invalid"):
            if status == "unknown":
                leads.append(
                    {
                        "lead_id": "",
                        "rule_id": "R5",
                        "object": f"pid:{pid}",
                        "condition_met": "B_unknown",
                        "needs_review": "Y",
                        "note": "进程签名无法判定，不作为无签名处理",
                        "evidence_refs": _json_refs(refs),
                        "ts_utc": row.get("ts_utc", ""),
                    }
                )
            continue

        established = [
            (conn_row, conn_fields)
            for conn_row, conn_fields in live
            if (conn_fields.get("state") or "").upper() == "ESTABLISHED"
        ]
        external = [
            pair for pair in established if not _r5_is_loopback(pair[1].get("remote", ""))
        ]
        confidence = "高" if external else "中"
        main_conn_row, main_conn_fields = established[0] if established else live[0]

        refs.append(f"timeline.csv#L{main_conn_row.get('_line', 0)}")
        conn_ref = (main_conn_row.get("evidence_ref") or "").strip()
        if conn_ref and conn_ref.lower() != "unknown#l0":
            refs.append(conn_ref)

        display = _display_path(exe)
        state = (main_conn_fields.get("state") or "").upper()
        reason = f"进程 {display}（pid={pid}）位于临时目录且无有效数字签名（status={status}）"
        if state == "ESTABLISHED":
            reason += f"；存在 ESTABLISHED 连接 {main_conn_fields.get('remote', '')}"
            if external:
                reason += "（非回环）"
            else:
                reason += "（仅回环）"
        else:
            reason += f"；处于 {state} 监听状态，未见外联"

        findings.append(
            {
                "finding_id": "",
                "rule_id": "R5",
                "confidence": confidence,
                "needs_review": "Y",
                "object": f"pid:{pid}",
                "ts_utc": row.get("ts_utc", ""),
                "evidence_refs": _json_refs(refs),
                "reason": reason,
                "how_to_verify": f"任务管理器 → 详细信息 → 找 pid {pid} → 看映像路径；再 netstat -ano | findstr :{pid} 对照连接",
            }
        )

    return findings, leads


# ---------------------------------------------------------------------------
# 自测、排序与入口
# ---------------------------------------------------------------------------

def run_selftests() -> bool:
    """R1 两个负例 + R2 三个写死字符串自测。"""
    system_root = os.environ.get("SystemRoot") or os.environ.get("windir") or r"C:\Windows"
    notepad = os.path.join(system_root, "System32", "notepad.exe")
    fake_unsigned = os.path.join(system_root, "System32", "fake_unsigned.exe")

    r1_cases = [
        (notepad, "valid", "none"),
        (fake_unsigned, "unsigned", "lead:B_only"),
    ]
    all_ok = True
    for exe_path, status, expected in r1_cases:
        judged = _r1_classify(exe_path, status)
        got = judged["kind"]
        if judged["kind"] == "lead":
            got = "lead:" + judged["condition_met"]
        ok = got == expected
        all_ok = all_ok and ok
        print(f"[{'PASS' if ok else 'FAIL'}] R1 负例: {exe_path} ({status}) -> {got} (期望 {expected})")

    r2_cases = [
        ("powershell", "-w hidden -enc AAA", True),
        ("powershell", "-ExecutionPolicy Bypass -File a.ps1", False),
        ("powershell", "-Encoding UTF8 -Command x", False),
    ]
    for command, arguments, expected in r2_cases:
        got, _ = _r2_match(command, arguments)
        ok = got == expected
        all_ok = all_ok and ok
        print(f"[{'PASS' if ok else 'FAIL'}] R2 自测: {command} {arguments} -> {got} (期望 {expected})")
    r6_cases = [
        (
            {
                "ts_utc": "2026-12-22T10:00:00Z",
                "event_id": "4720",
                "account": "probe9",
                "object": "probe9",
                "detail": "account=probe9; subject_user=Administrator",
                "evidence_ref": "raw/Security.evtx#EventRecordID=9001",
                "_line": 900,
            },
            [],
            1,
            False,
        ),
        (
            {
                "ts_utc": "2026-12-22T10:00:00Z",
                "event_id": "4720",
                "account": "probe9",
                "object": "probe9",
                "detail": "account=probe9; subject_user=Administrator",
                "evidence_ref": "raw/Security.evtx#EventRecordID=9001",
                "_line": 900,
            },
            [
                {
                    "ts_utc": "2026-12-22T10:05:00Z",
                    "event_id": "4624",
                    "account": "probe9",
                    "object": "probe9",
                    "detail": "",
                    "evidence_ref": "raw/Security.evtx#EventRecordID=9010",
                    "_line": 910,
                }
            ],
            1,
            True,
        ),
    ]
    for created_row, logon_rows, expect_count, expect_rel in r6_cases:
        got = _build_r6([created_row] + logon_rows)
        got_rel = bool(got) and "4624" in got[0]["reason"]
        ok = len(got) == expect_count and got_rel == expect_rel
        all_ok = all_ok and ok
        print(
            f"[{'PASS' if ok else 'FAIL'}] R6 自测: {created_row['account']} -> {len(got)} 条, "
            f"含4624={got_rel} (期望 {expect_count} 条, 含4624={expect_rel})"
        )
    def _fail(ts: str, account: str, line: int) -> dict:
        return {
            "ts_utc": ts,
            "event_id": "4625",
            "account": account,
            "object": account,
            "detail": f"account={account}; logon_type=3; src_ip=10.0.0.9",
            "evidence_ref": f"raw/Security.evtx#EventRecordID={line}",
            "_line": line,
        }

    def _ok(ts: str, account: str, line: int) -> dict:
        return {
            "ts_utc": ts,
            "event_id": "4624",
            "account": account,
            "object": account,
            "detail": f"account={account}; logon_type=3; src_ip=10.0.0.9",
            "evidence_ref": f"raw/Security.evtx#EventRecordID={line}",
            "_line": line,
        }

    r7_cases = [
        (
            [_fail("2026-12-22T11:00:00Z", "probe9", 800),
             _fail("2026-12-22T11:01:30Z", "probe9", 801),
             _fail("2026-12-22T11:03:00Z", "probe9", 802)],
            [],
            "中",
        ),
        (
            [_fail("2026-12-22T11:00:00Z", "probe9", 800),
             _fail("2026-12-22T11:01:30Z", "probe9", 801),
             _fail("2026-12-22T11:03:00Z", "probe9", 802)],
            [_ok("2026-12-22T11:09:00Z", "probe9", 810)],
            "高",
        ),
        (
            [_fail("2026-12-22T12:00:00Z", "probe9", 820),
             _fail("2026-12-22T12:02:00Z", "probe9", 821)],
            [],
            "",
        ),
    ]
    for fail_rows, ok_rows, expect_conf in r7_cases:
        got = _build_r7(fail_rows + ok_rows)
        got_conf = got[0]["confidence"] if got else ""
        expect_count = 1 if expect_conf else 0
        ok = len(got) == expect_count and got_conf == expect_conf
        all_ok = all_ok and ok
        print(
            f"[{'PASS' if ok else 'FAIL'}] R7 自测: {len(fail_rows)} 次失败 -> {len(got)} 条, "
            f"置信度={got_conf or '无'} (期望 {expect_count} 条, 置信度={expect_conf or '无'})"
        )

    temp_exe = str(Path(os.environ.get("TEMP", r"C:\Users\Public")) / "r5test.exe")

    def _r5_rows(pid: int, status: str, proto: str, remote: str, state: str) -> list[dict]:
        return [
            {
                "ts_utc": "2026-12-22T11:00:00Z",
                "category": "process",
                "event_id": "",
                "object": f"pid {pid}",
                "detail": f"pid={pid}; ppid=1; exe={temp_exe}; cmdline=; signature={status}",
                "evidence_ref": "unknown#L0",
                "_line": 900,
            },
            {
                "ts_utc": "2026-12-22T11:00:01Z",
                "category": "network",
                "event_id": "",
                "object": f"pid {pid}",
                "detail": f"pid={pid}; proto={proto}; local=0.0.0.0:4444; remote={remote}; state={state}",
                "evidence_ref": "unknown#L0",
                "_line": 901,
            },
        ]

    r5_cases = [
        (_r5_rows(9001, "unsigned", "TCP", "45.33.12.9:443", "ESTABLISHED"), 1, "高"),
        (_r5_rows(9002, "unsigned", "TCP", "", "LISTENING"), 1, "中"),
        (_r5_rows(9003, "unsigned", "TCP", "127.0.0.1:8080", "ESTABLISHED"), 1, "中"),
        (_r5_rows(9004, "unknown", "TCP", "", "LISTENING"), 0, ""),
    ]
    for rows, expect_count, expect_conf in r5_cases:
        got, got_leads = _build_r5(rows)
        got_conf = got[0]["confidence"] if got else ""
        ok = len(got) == expect_count and got_conf == expect_conf
        if expect_count == 0:
            ok = ok and len(got_leads) == 1 and got_leads[0]["condition_met"] == "B_unknown"
        all_ok = all_ok and ok
        tail = f", leads={len(got_leads)}" if expect_count == 0 else ""
        print(
            f"[{'PASS' if ok else 'FAIL'}] R5 自测: 状态={rows[1]['detail'].split('state=')[1]}"
            f" -> {len(got)} 条, 置信度={got_conf or '无'}{tail} "
            f"(期望 {expect_count} 条, 置信度={expect_conf or '无'})"
        )

    return all_ok


def _finalize_findings(findings: list[dict]) -> list[dict]:
    findings.sort(
        key=lambda item: (
            _CONF_ORDER.get(item.get("confidence", ""), 99),
            item.get("ts_utc", ""),
            item.get("rule_id", ""),
            item.get("object", ""),
        )
    )
    for idx, item in enumerate(findings, 1):
        item["finding_id"] = f"F{idx:03d}"
    return findings


def _finalize_leads(leads: list[dict]) -> list[dict]:
    leads.sort(key=lambda item: (item.get("rule_id", ""), item.get("ts_utc", ""), item.get("object", "")))
    for idx, item in enumerate(leads, 1):
        item["lead_id"] = f"L{idx:03d}"
    return leads


def build_analysis(case_dir: Path) -> tuple[list[dict], list[dict]]:
    """读取 case，返回 (findings, leads)。"""
    timeline_rows = _read_timeline(case_dir)
    manifest_map = _load_manifest_map(case_dir)

    r1_findings, leads = _build_r1(timeline_rows, manifest_map)
    r2_findings = _build_r2(case_dir, timeline_rows)
    r3_findings = _build_r3(case_dir, timeline_rows)
    r5_findings, r5_leads = _build_r5(timeline_rows)
    r6_findings = _build_r6(timeline_rows)
    r7_findings = _build_r7(timeline_rows)

    findings = _finalize_findings(
        r1_findings + r2_findings + r3_findings + r5_findings + r6_findings + r7_findings
    )
    leads = _finalize_leads(leads + r5_leads)
    return findings, leads


def run_analyze(case_arg: str) -> int:
    """analyze 子命令入口。"""
    case_dir = Path(case_arg)
    timeline_path = case_dir / "timeline.csv"
    manifest_path = case_dir / "manifest.csv"

    if not case_dir.is_dir():
        print(f"[错误] case 目录不存在：{case_dir}")
        return 2
    if not manifest_path.is_file():
        print(f"[错误] 找不到 manifest.csv：{manifest_path}")
        return 2
    if not timeline_path.is_file():
        print(f"[错误] 找不到 timeline.csv：{timeline_path}")
        return 2

    print("自测：")
    if not run_selftests():
        print("[错误] 自测未通过，停止研判。")
        return 3

    findings, leads = build_analysis(case_dir)

    findings_path = case_dir / "findings.csv"
    with open(findings_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FINDING_COLUMNS)
        writer.writeheader()
        writer.writerows(findings)

    leads_path = case_dir / "leads.csv"
    with open(leads_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=LEAD_COLUMNS)
        writer.writeheader()
        writer.writerows(leads)

    print("研判规则：R1 / R2 / R3 / R5 / R6 / R7")
    print(f"findings：{len(findings)} 条 -> {findings_path}")
    for item in findings:
        print(
            f"  [{item['finding_id']}] {item['rule_id']} {item['object']} | "
            f"{item['confidence']} | {item['reason']}"
        )
    print(f"leads：{len(leads)} 条 -> {leads_path}")
    for item in leads:
        print(
            f"  [{item['lead_id']}] {item['rule_id']} {item['object']} | "
            f"{item['condition_met']} | {item['note']}"
        )
    return 0