# -*- coding: utf-8 -*-
r"""
SuyingTrace Section 6 EVTX 日志解析模块。

只解析 4 个事件 ID：
  Security.evtx -> 4624 / 4625 / 4720
  System.evtx   -> 7045

对外入口：
  parse_evtx(evtx_path, channel) -> list[dict]
  run_evtxstat(case_arg) -> int
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import xml.etree.ElementTree as ET

from Evtx.Evtx import Evtx

SECURITY_EVENT_IDS = (4624, 4625, 4720)
SYSTEM_EVENT_IDS = (7045,)

# 与 timeline.py 保持一致：证据主机时区固定 UTC+08:00
LOCAL_TZ = timezone(timedelta(hours=8))


def _local_name(tag: str) -> str:
    """去掉 XML 命名空间，只保留元素本地名。"""
    if "}" in tag:
        return tag.rsplit("}", 1)[-1]
    return tag


def _allowed_ids(channel: str) -> set[int]:
    """把通道名归一成允许的事件 ID 集合；不认识返回空集合。"""
    key = (channel or "").strip().lower()
    if key.endswith(".evtx"):
        key = key[:-5]
    if key == "security":
        return set(SECURITY_EVENT_IDS)
    if key == "system":
        return set(SYSTEM_EVENT_IDS)
    return set()


def _parse_event_time(text: str):
    """解析 SystemTime（带 Z 的 UTC 字符串），失败返回 None。"""
    text = (text or "").strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _time_fields(dt) -> tuple[str, str, str]:
    """返回 (ts_utc, ts_local, tz)，本地时间按运行机器的时区换算。"""
    if dt is None:
        return "", "", "UTC+08:00"
    ts_utc = dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    local = dt.astimezone()
    label = local.strftime("%z")
    tz = f"UTC{label[:3]}:{label[3:]}" if len(label) == 5 else "UTC+08:00"
    return ts_utc, local.strftime("%Y-%m-%d %H:%M:%S"), tz


def _extract_event_data(root) -> dict[str, str]:
    """把 EventData 里所有 <Data Name="..."> 收集成字典。"""
    data: dict[str, str] = {}
    for node in root.iter():
        if _local_name(node.tag) != "Data":
            continue
        name = (node.attrib.get("Name") or "").strip()
        if name and name not in data:
            data[name] = (node.text or "").strip()
    return data


def parse_record_xml(xml_text: str, channel: str) -> dict | None:
    """解析单条事件 XML；不是目标事件或 XML 损坏时返回 None。"""
    allowed = _allowed_ids(channel)
    if not allowed:
        return None
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None

    event_id = 0
    record_id = ""
    time_text = ""
    for node in root.iter():
        name = _local_name(node.tag)
        if name == "EventID" and not event_id:
            try:
                event_id = int((node.text or "").strip())
            except (TypeError, ValueError):
                event_id = 0
        elif name == "EventRecordID" and not record_id:
            record_id = (node.text or "").strip()
        elif name == "TimeCreated" and not time_text:
            time_text = (node.attrib.get("SystemTime") or "").strip()

    if event_id not in allowed:
        return None

    data = _extract_event_data(root)
    ts_utc, ts_local, tz = _time_fields(_parse_event_time(time_text))

    account = data.get("TargetUserName", "")
    if event_id == 7045:
        account = data.get("AccountName", "")
    src_ip = data.get("IpAddress", "")
    if src_ip == "-":
        src_ip = ""

    return {
        "event_id": event_id,
        "ts_utc": ts_utc,
        "ts_local": ts_local,
        "tz": tz,
        "account": account,
        "logon_type": data.get("LogonType", ""),
        "src_ip": src_ip,
        "subject_user": data.get("SubjectUserName", ""),
        "service_name": data.get("ServiceName", ""),
        "image_path": data.get("ImagePath", ""),
        "start_type": data.get("StartType", ""),
        "raw_record_id": record_id,
        "status": data.get("Status", ""),
        "sub_status": data.get("SubStatus", ""),
        "service_type": data.get("ServiceType", ""),
        "account_name": data.get("AccountName", ""),
    }


def parse_evtx(evtx_path, channel: str) -> list[dict]:
    """解析一个 .evtx 文件，返回目标事件字典列表。

    文件不存在、损坏或打不开时打印错误并返回空列表，不抛异常。
    """
    path = Path(evtx_path)
    allowed = _allowed_ids(channel)
    if not allowed:
        print(f"[错误] 不支持的日志通道：{channel}（只支持 Security / System）")
        return []
    if not path.is_file():
        print(f"[错误] EVTX 文件不存在：{path}")
        return []

    rows: list[dict] = []
    try:
        with Evtx(str(path)) as log:
            for record in log.records():
                try:
                    xml_text = record.xml()
                except Exception:
                    continue
                row = parse_record_xml(xml_text, channel)
                if row is not None:
                    rows.append(row)
    except Exception as exc:
        print(f"[错误] 解析 EVTX 失败：{path}：{exc}")
        return []
    return rows


def run_evtxstat(case_arg: str) -> int:
    """evtxstat 子命令入口：统计 Security/System 四个事件 ID 的条数。"""
    case_dir = Path(case_arg)
    if not case_dir.is_dir():
        print(f"[错误] case 目录不存在：{case_dir}")
        return 2

    raw_dir = case_dir / "raw"
    targets = [
        ("Security", raw_dir / "Security.evtx", SECURITY_EVENT_IDS),
        ("System", raw_dir / "System.evtx", SYSTEM_EVENT_IDS),
    ]

    print("=== 溯影 SuyingTrace EVTX 事件统计 ===")
    print(f"case 目录：{case_dir.resolve()}")
    print()

    missing = False
    for channel, path, ids in targets:
        counts: Counter = Counter()
        if path.is_file():
            rows = parse_evtx(path, channel)
            counts.update(row["event_id"] for row in rows)
        else:
            print(f"[错误] 找不到日志文件：{path}")
            missing = True
        print(f"[{channel}] {path.name}")
        for event_id in ids:
            print(f"  {event_id:<5} {counts.get(event_id, 0)}")
        print()

    return 1 if missing else 0


if __name__ == "__main__":
    raise SystemExit("请使用 python -m suyingtrace evtxstat --case cases\\probe")
