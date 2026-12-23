r"""结构化补充采集：服务注册表 + 计划任务 XML。

规则文件里没有写、但 R2 / R3 必须用到的数据：
- supplement\services.csv：从 HKLM\SYSTEM\CurrentControlSet\Services\* 读服务配置
- raw\tasks\<原相对路径>：复制 System32\Tasks 下的任务 XML 原件
- supplement\tasks.csv：解析任务 XML 的任务名、命令、参数、用户、权限、触发器摘要

注意：Windows 任务计划程序在 System32\Tasks 下保存的任务文件通常没有 .xml 扩展名，
文件内容本身是 XML（多为 UTF-16 LE BOM），所以这里逐个文件尝试解析，而不是只找 *.xml。
"""

import os
import winreg
import xml.etree.ElementTree as ET
from pathlib import Path

SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
SERVICES_TARGET = r"HKLM\SYSTEM\CurrentControlSet\Services"
SERVICES_HEADER = [
    "name", "type", "start", "image_path", "object_name", "display_name", "status", "error",
]
TASKS_HEADER = [
    "task_name", "file_path", "command", "arguments", "user_id", "run_level",
    "trigger_summary", "status", "error",
]
# 这些是任务目录里明确不是任务定义的杂项文件，记录 missing 后跳过
SKIP_NAMES = {"desktop.ini", "thumbs.db"}


def _local_tag(tag):
    # 命名空间无关：{http://...}Task -> Task
    if not isinstance(tag, str):
        return ""
    return tag.rsplit("}", 1)[-1]


def _find_first(root, name):
    # 在整棵 XML 树里找第一个本地标签名等于 name 的元素（不区分命名空间）
    for el in root.iter():
        if _local_tag(el.tag) == name:
            return el
    return None


def _text_of(root, name):
    el = _find_first(root, name)
    if el is None or el.text is None:
        return ""
    return el.text.strip()


def _trigger_summary(root):
    # 把 <Triggers> 下的每个触发器压缩成一行，例如：
    # TimeTrigger(StartBoundary=..., Interval=PT5M)
    triggers = _find_first(root, "Triggers")
    if triggers is None:
        return ""
    parts = []
    for trig in list(triggers):
        if not isinstance(trig.tag, str):
            continue
        tname = _local_tag(trig.tag)
        details = []
        for field in ("StartBoundary", "EndBoundary", "Interval", "Duration", "Delay",
                      "UserId", "Subscription", "Enabled"):
            el = _find_first(trig, field)
            if el is not None and el.text and el.text.strip():
                value = " ".join(el.text.split())
                if len(value) > 300:
                    value = value[:300] + "..."
                details.append(f"{field}={value}")
        if details:
            parts.append(f"{tname}({', '.join(details)})")
        else:
            parts.append(tname)
    return "; ".join(parts)


def _query_value(key, name):
    # 读注册表值；值不存在返回空字符串
    try:
        value, _ = winreg.QueryValueEx(key, name)
    except OSError:
        return ""
    if isinstance(value, (list, tuple)):
        return "|".join(str(v) for v in value)
    if isinstance(value, int):
        return str(value)
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def _collect_services():
    """读服务注册表，返回 (rows, root_error)。root_error 非空表示 Services 根键没打开。"""
    rows = []
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY)
    except OSError as e:
        return rows, f"无法打开服务注册表根键：{e}"

    names = []
    try:
        i = 0
        while True:
            try:
                name = winreg.EnumKey(root, i)
            except OSError:
                break
            names.append(name)
            i += 1
    finally:
        root.Close()

    for name in sorted(names, key=str.lower):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, SERVICES_KEY + "\\" + name) as sub:
                rows.append({
                    "name": name,
                    "type": _query_value(sub, "Type"),
                    "start": _query_value(sub, "Start"),
                    "image_path": _query_value(sub, "ImagePath"),
                    "object_name": _query_value(sub, "ObjectName"),
                    "display_name": _query_value(sub, "DisplayName"),
                    "status": "ok",
                    "error": "",
                })
        except OSError as e:
            rows.append({
                "name": name, "type": "", "start": "", "image_path": "",
                "object_name": "", "display_name": "", "status": "missing",
                "error": f"读取服务子键失败：{e}",
            })
    return rows, ""


def _extract_task(root, rel_text):
    """从 Task XML 提取一行任务字段；根元素不是 <Task> 时返回 None。"""
    if _local_tag(root.tag) != "Task":
        return None
    task_name = _text_of(root, "URI").lstrip("\\/") or rel_text
    return {
        "task_name": task_name,
        "command": _text_of(root, "Command"),
        "arguments": _text_of(root, "Arguments"),
        "user_id": _text_of(root, "UserId"),
        "run_level": _text_of(root, "RunLevel"),
        "trigger_summary": _trigger_summary(root),
    }


def _missing_task_row(rel_text, reason):
    return {
        "task_name": rel_text,
        "file_path": rel_text,
        "command": "", "arguments": "", "user_id": "", "run_level": "",
        "trigger_summary": "", "status": "missing", "error": reason,
    }


def _default_tasks_root():
    # 正常情况下就是 C:\Windows\System32\Tasks；用 SystemRoot 以防系统盘不是 C:
    return Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "Tasks"


def _collect_tasks(case_dir, safe_write_unique, tasks_root=None):
    """遍历任务目录：解析 XML、复制原件到 raw\tasks\，返回 (rows, root_error)。"""
    tasks_root = Path(tasks_root) if tasks_root is not None else _default_tasks_root()
    rows = []
    if not tasks_root.is_dir():
        return rows, f"任务目录不存在：{tasks_root}"

    def _on_walk_error(err):
        # 某个子目录无法访问时记一行 missing，不中断整次采集
        bad = Path(getattr(err, "filename", "") or tasks_root)
        try:
            rel_text = str(bad.relative_to(tasks_root)).replace("/", "\\")
        except ValueError:
            rel_text = str(bad)
        rows.append(_missing_task_row(rel_text, f"目录不可读：{err}"))

    for dirpath, dirnames, filenames in os.walk(tasks_root, onerror=_on_walk_error):
        dirnames.sort(key=str.lower)
        for filename in sorted(filenames, key=str.lower):
            full = Path(dirpath) / filename
            rel = full.relative_to(tasks_root)
            rel_text = str(rel).replace("/", "\\")

            if filename.lower() in SKIP_NAMES:
                rows.append(_missing_task_row(rel_text, "非任务定义文件，跳过"))
                continue

            try:
                raw = full.read_bytes()
            except OSError as e:
                rows.append(_missing_task_row(rel_text, f"读取任务文件失败：{e}"))
                continue

            try:
                root = ET.fromstring(raw)
            except (ET.ParseError, ValueError, LookupError) as e:
                rows.append(_missing_task_row(rel_text, f"XML 解析失败：{e}"))
                continue

            parsed = _extract_task(root, rel_text)
            if parsed is None:
                rows.append(_missing_task_row(rel_text, "XML 根元素不是 Task，跳过"))
                continue

            # 原件保留子目录结构复制到 case\raw\tasks\，走安全写入（不覆盖已有文件）
            rel_raw = os.path.join("raw", "tasks", str(rel))
            try:
                safe_write_unique(case_dir, rel_raw, raw)
            except (OSError, ValueError) as e:
                rows.append(_missing_task_row(rel_text, f"复制任务原件失败：{e}"))
                continue

            row = dict(parsed)
            row["file_path"] = rel_text
            row["status"] = "ok"
            row["error"] = ""
            rows.append(row)
    return rows, ""


def _write_csv(case_dir, rel_path, header, rows):
    # 所有字段统一转字符串，空值写空字符串；写盘复用 collect 的安全写入
    normalized = []
    for row in rows:
        normalized.append(["" if row.get(col) is None else str(row.get(col, "")) for col in header])
    from .collect import save_csv
    return save_csv(case_dir, rel_path, header, normalized)


def run_supplement(case_dir, tasks_root=None):
    """执行两项补充采集，返回 [(artifact, source_type, manifest_result), ...]。"""
    from .collect import _result, safe_write_unique

    case_dir = Path(case_dir).resolve()
    (case_dir / "supplement").mkdir(parents=True, exist_ok=True)
    (case_dir / "raw" / "tasks").mkdir(parents=True, exist_ok=True)

    results = []

    # 1) 服务注册表 -> supplement\services.csv
    svc_rows, svc_error = _collect_services()
    if svc_error:
        svc_rows = [{
            "name": "", "type": "", "start": "", "image_path": "",
            "object_name": "", "display_name": "", "status": "missing",
            "error": svc_error,
        }]
    stored, size, sha = _write_csv(
        case_dir, os.path.join("supplement", "services.csv"), SERVICES_HEADER, svc_rows
    )
    results.append((
        "SupplementServices", "REGISTRY_KEY",
        _result("missing" if svc_error else "ok", SERVICES_TARGET,
                error=svc_error, stored_path=stored, size=size, sha256=sha),
    ))

    # 2) 任务 XML -> raw\tasks\ + supplement\tasks.csv
    task_rows, task_error = _collect_tasks(case_dir, safe_write_unique, tasks_root=tasks_root)
    if task_error:
        task_rows = [_missing_task_row("", task_error)]
    tasks_target = str(Path(tasks_root) if tasks_root is not None else _default_tasks_root())
    stored, size, sha = _write_csv(
        case_dir, os.path.join("supplement", "tasks.csv"), TASKS_HEADER, task_rows
    )
    results.append((
        "SupplementTasks", "FILE",
        _result("missing" if task_error else "ok", tasks_target,
                error=task_error, stored_path=stored, size=size, sha256=sha),
    ))
    return results
