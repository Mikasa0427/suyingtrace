# -*- coding: utf-8 -*-
r"""
生成单文件 HTML 报告：
    python -m suyingtrace report --case cases\s1
    python -m suyingtrace report --case cases\s2 --out report\case-s2.html

报告固定六章 + 附录：
  1. 案件与主机信息
  2. 采集范围与规则清单
  3. 采集覆盖（六个状态数 + supplement 两行）
  4. 时间线概览（总数、跨度、八类分布、Top 10 关键事件）
  5. 可疑点（findings 卡片 + leads 待核查线索）
  6. 局限与未覆盖

要求：单文件 HTML、内嵌 CSS、A4 打印友好、无外部 CDN/字体/脚本。
所有数字来自 case 目录下的 CSV，不在代码里写死。
"""

from __future__ import annotations

import csv
import html
import json
import os
import platform
import re
import socket
from collections import Counter, OrderedDict
from datetime import datetime
from pathlib import Path

from . import __version__

DISCLAIMER = "本报告为应急响应现场采集记录，不构成电子数据鉴定意见"

PURPOSE = "自建隔离环境里的教学演练：采一遍 Windows 主机现场，做时间线和研判"

# 时间线的八类事件源。报告里按这个顺序列，缺的补 0，避免"看起来只有五类"。
CATEGORIES = [
    ("autorun", "自启动"),
    ("service", "服务"),
    ("scheduled_task", "计划任务"),
    ("process", "进程"),
    ("network", "网络"),
    ("logon", "登录"),
    ("account", "账号"),
    ("service_install", "服务安装"),
]

LIMITS = [
    "没采 4688（进程创建）和 4104（PowerShell 脚本块），进程只能看到采集那一刻的快照，"
    "父子关系、时间先后都补不出来。",
    "登录之后的进程关联这条没做，报告里也没有这块分析。",
    "WMI 这一类源不支持，manifest 里标 unsupported，不进研判。",
    "4625、4720 靠审核策略，目标机没开审核就没有这两类事件。本机在 S2 前按 GUID 开了；"
    "没开的机器，报告这里只写「数据缺失」，不猜。",
    "活体采集本身的毛病：会动 atime；进程表重启就没了；rootkit 能骗过它；"
    "R3 展开路径靠当前环境变量，换台机器跑结果可能不一样。",
    "这次没导 System.evtx，7045（服务安装）是 0。R3 判服务看的是注册表 supplement，不靠 7045。",
]

SCOPE_NOTE = (
    "不修改系统配置和业务数据、不删除、不自动处置、不发起外联；所有写入仅限指定 case 输出目录；"
    "活体采集会改变 atime 等状态。"
)


def _read_csv(path: Path) -> list[dict]:
    """读取 CSV；文件不存在时返回空列表。"""
    if not path.is_file():
        return []
    with open(path, "r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _esc(value) -> str:
    """HTML 转义，防止报告里的特殊字符破坏页面。"""
    return html.escape("" if value is None else str(value), quote=True)


def _parse_refs(raw: str) -> list[str]:
    """解析 findings.csv 里的 evidence_refs JSON 数组字符串。"""
    text = (raw or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
        if isinstance(data, list):
            return [str(item) for item in data if str(item).strip()]
    except Exception:
        pass
    return [text]


def _status_text(counter: Counter) -> str:
    """把状态统计转成 ok=41，missing=45 这种文本。"""
    if not counter:
        return ""
    order = ["ok", "missing", "denied", "unsupported", "timeout"]
    keys = [key for key in order if key in counter]
    keys.extend(key for key in counter if key not in order)
    return "，".join(f"{key}={counter[key]}" for key in keys)


def _rule_summary(manifest_rows: list[dict]) -> list[dict]:
    """按规则文件汇总 artifact 数、source 数、执行结果和规则哈希。"""
    groups: "OrderedDict[str, dict]" = OrderedDict()

    for row in manifest_rows:
        rule_file = (row.get("rule_file") or "(未知规则文件)").strip()
        if rule_file not in groups:
            groups[rule_file] = {
                "artifacts": set(),
                "sources": 0,
                "status": Counter(),
                "sha256": (row.get("rule_sha256") or "").strip(),
            }
        info = groups[rule_file]
        artifact = (row.get("artifact") or "").strip()
        if artifact:
            info["artifacts"].add(artifact)
        info["sources"] += 1
        status = (row.get("status") or "unknown").strip()
        info["status"][status] += 1
        if not info["sha256"]:
            info["sha256"] = (row.get("rule_sha256") or "").strip()

    result: list[dict] = []
    for rule_file, info in groups.items():
        result.append(
            {
                "rule_file": rule_file,
                "artifacts": len(info["artifacts"]),
                "artifact_names": "、".join(sorted(info["artifacts"])),
                "sources": info["sources"],
                "result": _status_text(info["status"]),
                "sha256": info["sha256"],
            }
        )
    return result


def _coverage(manifest_rows: list[dict]) -> dict:
    """采集覆盖：六个状态数各自单列，不合并、不剔除分母。"""
    counts = Counter((row.get("status") or "unknown").strip() for row in manifest_rows)
    total = len(manifest_rows)
    ok = counts.get("ok", 0)
    return {
        "total": total,
        "ok": ok,
        "denied": counts.get("denied", 0),
        "unsupported": counts.get("unsupported", 0),
        "missing": counts.get("missing", 0),
        "timeout": counts.get("timeout", 0),
        "ratio": f"{ok * 100.0 / total:.1f}%" if total else "—",
    }


def _supplement_rows(manifest_rows: list[dict]) -> list[dict]:
    """supplement 的两行（服务、计划任务的结构化补充采集）单独统计。"""
    result = []
    for name in ("SupplementServices", "SupplementTasks"):
        rows = [row for row in manifest_rows if (row.get("artifact") or "").strip() == name]
        if not rows:
            continue
        status = Counter((row.get("status") or "unknown").strip() for row in rows)
        size = 0
        for row in rows:
            try:
                size += int(float(row.get("bytes") or 0))
            except ValueError:
                pass
        result.append(
            {
                "artifact": name,
                "sources": len(rows),
                "status": _status_text(status),
                "bytes": size,
            }
        )
    return result


def _timeline_stats(timeline_rows: list[dict]) -> dict:
    """时间线：总数、时间跨度、八类分布。忽略 1970 的占位时间。"""
    counts = Counter((row.get("category") or "").strip() for row in timeline_rows)
    times = [
        (row.get("ts_utc") or "").strip()
        for row in timeline_rows
        if (row.get("ts_utc") or "").strip()
        and not (row.get("ts_utc") or "").startswith("1970-01-01")
    ]
    return {
        "total": len(timeline_rows),
        "start": min(times) if times else "",
        "end": max(times) if times else "",
        "counts": counts,
        "categories": [(key, label, counts.get(key, 0)) for key, label in CATEGORIES],
    }


def _top_events(timeline_rows: list[dict], findings: list[dict], limit: int = 10) -> list[dict]:
    """Top 事件：先取可疑点直接引用到的行，不够 10 条再用账号/自启动/登录失败补齐。

    这样表里的每一行都能在 findings 或 timeline 里对上，不是另挑的样本。
    """
    picked: "OrderedDict[int, dict]" = OrderedDict()

    for row in findings:
        for ref in _parse_refs(row.get("evidence_refs") or ""):
            match = re.search(r"timeline\.csv#L(\d+)", ref)
            if not match:
                continue
            index = int(match.group(1)) - 2  # 第 1 行是表头
            if 0 <= index < len(timeline_rows):
                picked.setdefault(index, timeline_rows[index])

    if len(picked) < limit:
        seen = {
            ((row.get("action") or "").strip(), (row.get("object") or "").strip())
            for row in picked.values()
        }
        for index, row in enumerate(timeline_rows):
            if index in picked:
                continue
            action = (row.get("action") or "").strip()
            category = (row.get("category") or "").strip()
            if category == "account" or action in ("新建账号", "Run键自启动", "登录失败"):
                key = (action, (row.get("object") or "").strip())
                if key in seen:
                    continue
                seen.add(key)
                picked[index] = row
            if len(picked) >= limit:
                break

    events = list(picked.values())
    events.sort(key=lambda row: (row.get("ts_utc") or ""))
    return events[:limit]


def _finding_card(row: dict) -> str:
    """生成一条可疑点小卡片。"""
    finding_id = (row.get("finding_id") or "").strip()
    rule_id = (row.get("rule_id") or "").strip()
    obj = (row.get("object") or "").strip()
    ts_utc = (row.get("ts_utc") or "").strip()
    confidence = (row.get("confidence") or "").strip()
    needs = (row.get("needs_review") or "").strip()
    reason = (row.get("reason") or "").strip()
    how = (row.get("how_to_verify") or "").strip()
    refs = _parse_refs(row.get("evidence_refs") or "")

    if needs.upper() == "Y":
        needs_text = "是（Y）"
    elif needs.upper() == "N":
        needs_text = "否（N）"
    else:
        needs_text = needs or "未知"

    refs_html = " ".join(
        f'<span class="chip">{_esc(item)}</span>' for item in refs
    )
    if not refs_html:
        refs_html = '<span class="muted">（无）</span>'

    # R5 的连接类型必须在卡片上写清楚，避免把回环当成真实外联。
    r5_note = ""
    if rule_id.upper() == "R5":
        if "仅回环" in reason:
            r5_note = '<span class="badge badge-warn">回环模拟，非真实外联</span>'
        elif "非回环" in reason:
            r5_note = '<span class="badge">非回环连接，需确认对端</span>'

    return f"""
    <div class="card">
      <div class="card-head">
        <span class="badge badge-rule">{_esc(rule_id)}</span>
        <span class="obj">{_esc(obj)}</span>
        <span class="badge">{_esc(finding_id)}</span>
        <span class="badge">置信度：{_esc(confidence)}</span>
        <span class="badge badge-warn">需复核：{_esc(needs_text)}</span>
        {r5_note}
      </div>
      <table class="kv">
        <tr>
          <th>规则号</th><td>{_esc(rule_id)}</td>
          <th>对象</th><td>{_esc(obj)}</td>
        </tr>
        <tr>
          <th>时间（UTC）</th><td colspan="3">{_esc(ts_utc)}</td>
        </tr>
        <tr>
          <th>判断依据</th><td colspan="3">{_esc(reason)}</td>
        </tr>
        <tr>
          <th>证据引用</th><td colspan="3">{refs_html}</td>
        </tr>
        <tr>
          <th>如何人工核验</th><td colspan="3" class="pre">{_esc(how)}</td>
        </tr>
      </table>
    </div>
    """


def _build_html(
    case_dir: Path,
    manifest_rows: list[dict],
    timeline_rows: list[dict],
    findings: list[dict],
    leads: list[dict],
) -> str:
    """拼出完整的单文件 HTML 报告。"""
    first = manifest_rows[0] if manifest_rows else {}

    case_id = (first.get("case_id") or case_dir.name).strip()
    host = (first.get("host") or socket.gethostname()).strip()
    collector = (
        first.get("collector_user")
        or os.environ.get("USERNAME")
        or ""
    ).strip()

    is_admin_raw = (first.get("is_admin") or "").strip().upper()
    if is_admin_raw == "Y":
        is_admin_text = "是（Y）"
    elif is_admin_raw == "N":
        is_admin_text = "否（N）"
    else:
        is_admin_text = "未知"

    start_utc = (first.get("start_utc") or "").strip()
    end_utc = (first.get("end_utc") or "").strip()
    tz = (first.get("tz") or "").strip()
    if start_utc and end_utc:
        collect_time = f"{start_utc} ～ {end_utc}"
    else:
        collect_time = start_utc or end_utc or "未知"

    generated_at = datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")
    os_version = platform.platform()

    rules = _rule_summary(manifest_rows)
    if rules:
        rule_rows_html = "\n".join(
            (
                "<tr>"
                f"<td>{_esc(item['rule_file'])}</td>"
                f"<td>{item['artifacts']}</td>"
                f"<td>{item['sources']}</td>"
                f"<td>{_esc(item['result'])}</td>"
                f"<td class=\"mono small\">{_esc(item['sha256'][:16])}…</td>"
                "</tr>"
            )
            for item in rules
        )
        rule_hash_rows_html = "\n".join(
            (
                "<tr>"
                f"<td>{_esc(item['rule_file'])}</td>"
                f"<td class=\"mono\">{_esc(item['sha256'])}</td>"
                "</tr>"
            )
            for item in rules
            if item["sha256"]
        )
    else:
        rule_rows_html = '<tr><td colspan="5" class="empty">manifest.csv 中没有规则执行记录。</td></tr>'
        rule_hash_rows_html = ""

    coverage = _coverage(manifest_rows)
    supplements = _supplement_rows(manifest_rows)
    if supplements:
        supplement_rows_html = "\n".join(
            (
                "<tr>"
                f"<td>{_esc(item['artifact'])}</td>"
                f"<td>{item['sources']}</td>"
                f"<td>{_esc(item['status'])}</td>"
                f"<td>{item['bytes']}</td>"
                "</tr>"
            )
            for item in supplements
        )
    else:
        supplement_rows_html = '<tr><td colspan="4" class="empty">没有 supplement 采集记录。</td></tr>'

    stats = _timeline_stats(timeline_rows)
    category_rows_html = "\n".join(
        "<tr>"
        f"<td>{_esc(label)}</td>"
        f"<td class=\"mono\">{_esc(key)}</td>"
        f"<td class=\"num\">{count}</td>"
        "</tr>"
        for key, label, count in stats["categories"]
    )

    top_events = _top_events(timeline_rows, findings)
    if top_events:
        top_rows_html = "\n".join(
            "<tr>"
            f"<td class=\"mono nowrap\">{_esc(row.get('ts_utc') or '')}</td>"
            f"<td class=\"nowrap\">{_esc(row.get('category') or '')}</td>"
            f"<td class=\"nowrap\">{_esc(row.get('action') or '')}</td>"
            f"<td>{_esc(row.get('object') or '')}</td>"
            f"<td class=\"small\">{_esc((row.get('detail') or '')[:90])}</td>"
            f"<td class=\"mono small\">{_esc(row.get('evidence_ref') or '')}</td>"
            "</tr>"
            for row in top_events
        )
    else:
        top_rows_html = '<tr><td colspan="6" class="empty">timeline.csv 为空或没有可展示的事件。</td></tr>'

    if findings:
        findings_html = "\n".join(_finding_card(row) for row in findings)
    else:
        findings_html = '<p class="empty">未发现满足规则的可疑点。</p>'

    if leads:
        lead_rows = []
        for row in leads:
            lead_rows.append(
                "<tr>"
                f"<td>{_esc(row.get('lead_id') or '')}</td>"
                f"<td>{_esc(row.get('rule_id') or '')}</td>"
                f"<td>{_esc(row.get('object') or '')}</td>"
                f"<td>{_esc(row.get('condition_met') or '')}</td>"
                f"<td>{_esc(row.get('needs_review') or '')}</td>"
                f"<td>{_esc(row.get('note') or '')}</td>"
                f"<td>{_esc(row.get('evidence_refs') or '')}</td>"
                "</tr>"
            )
        leads_html = (
            '<h3>待核查线索（leads，不计入 findings）</h3>\n'
            '<table class="list">\n'
            "<thead><tr>"
            "<th>lead_id</th><th>规则</th><th>对象</th><th>满足条件</th>"
            "<th>需复核</th><th>说明</th><th>证据引用</th>"
            "</tr></thead>\n<tbody>\n"
            + "\n".join(lead_rows)
            + "\n</tbody>\n</table>"
        )
    else:
        leads_html = '<p class="muted">本次没有产生 leads。</p>'

    limits_html = "\n".join(f"<li>{_esc(item)}</li>" for item in LIMITS)

    manifest_head = manifest_rows[:20]
    if manifest_head:
        manifest_rows_html = "\n".join(
            "<tr>"
            f"<td class=\"small\">{_esc(row.get('target') or '')}</td>"
            f"<td>{_esc(row.get('status') or '')}</td>"
            f"<td class=\"num\">{_esc(row.get('bytes') or '')}</td>"
            f"<td class=\"mono small\">{_esc((row.get('sha256') or '')[:32])}</td>"
            "</tr>"
            for row in manifest_head
        )
    else:
        manifest_rows_html = '<tr><td colspan="4" class="empty">manifest.csv 为空。</td></tr>'

    return rf"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>溯影 SuyingTrace 现场采集报告 - {_esc(case_id)}</title>
<style>{CSS}</style>
</head>
<body>
  <header>
    <h1>溯影 SuyingTrace 现场采集报告</h1>
    <p class="subtitle">案件：{_esc(case_id)}　主机：{_esc(host)}　工具版本：{_esc(__version__)}</p>
  </header>

  <div class="disclaimer">
    <b>声明：</b>{DISCLAIMER}。{_esc(SCOPE_NOTE)}
  </div>

  <section>
    <h2>一、案件与主机信息</h2>
    <table class="info">
      <tr><th>案件编号</th><td>{_esc(case_id)}</td><th>主机名</th><td>{_esc(host)}</td></tr>
      <tr><th>采集人</th><td>{_esc(collector)}</td><th>是否管理员</th><td>{_esc(is_admin_text)}</td></tr>
      <tr><th>采集时间（UTC）</th><td colspan="3">{_esc(collect_time)}</td></tr>
      <tr><th>时区</th><td>{_esc(tz)}</td><th>系统版本</th><td>{_esc(os_version)}</td></tr>
      <tr><th>采集目的</th><td colspan="3">{_esc(PURPOSE)}</td></tr>
      <tr><th>报告生成时间</th><td colspan="3">{_esc(generated_at)}</td></tr>
    </table>
  </section>

  <section>
    <h2>二、采集范围与规则清单</h2>
    <table class="list">
      <thead>
        <tr>
          <th>规则文件</th>
          <th>artifact 数</th>
          <th>source 数</th>
          <th>执行结果</th>
          <th>sha256（前 16 位）</th>
        </tr>
      </thead>
      <tbody>
        {rule_rows_html}
      </tbody>
    </table>
    <p class="muted">
      这次采了五类：自启动、服务、计划任务、进程、网络，另加日志一类（导出的 evtx）。
      WMI 这一类不支持，manifest 里标 unsupported，不进研判。
    </p>
    <p class="muted">
      R3 用的服务注册表 <span class="mono">Start</span> / <span class="mono">ImagePath</span>、R2 用的任务 XML，
      都是 supplement 补采出来的，不是规则文件跑的；manifest 里来源记 <span class="mono">supplement.py</span>，
      第三章单独列表。上表里 <span class="mono">supplement.py</span> 那行也算补采，不是规则文件。
    </p>
    <p class="muted">
      报告里的数都从 case 目录的 CSV 来：timeline {len(timeline_rows)} 行，findings {len(findings)} 条，
      leads {len(leads)} 条。
    </p>
  </section>

  <section>
    <h2>三、采集覆盖</h2>
    <table class="list">
      <thead>
        <tr>
          <th>总 source 数</th>
          <th>执行成功（ok）</th>
          <th>策略拒绝（denied）</th>
          <th>WMI 不支持（unsupported）</th>
          <th>文件缺失（missing）</th>
          <th>超时（timeout）</th>
        </tr>
      </thead>
      <tbody>
        <tr>
          <td class="num">{coverage['total']}</td>
          <td class="num">{coverage['ok']}</td>
          <td class="num">{coverage['denied']}</td>
          <td class="num">{coverage['unsupported']}</td>
          <td class="num">{coverage['missing']}</td>
          <td class="num">{coverage['timeout']}</td>
        </tr>
      </tbody>
    </table>
    <p class="muted">
      ok 占总数的 {coverage['ratio']}。denied / unsupported / missing / timeout 四个数分开列，
      不合并，也不从分母里拿掉。denied 和 missing 的对象不进研判，但 manifest 里留着，能追。
    </p>
    <h3>结构化补充采集（supplement）</h3>
    <table class="list">
      <thead>
        <tr><th>artifact</th><th>source 数</th><th>执行结果</th><th>字节数</th></tr>
      </thead>
      <tbody>
        {supplement_rows_html}
      </tbody>
    </table>
  </section>

  <section>
    <h2>四、时间线概览</h2>
    <p>
      一共 <b>{stats['total']}</b> 条，从
      <span class="mono">{_esc(stats['start'])}</span> 到
      <span class="mono">{_esc(stats['end'])}</span>（UTC）。
      时间统一存 UTC，本地时区单独一列。
    </p>
    <table class="list">
      <thead>
        <tr><th>事件类别</th><th>category</th><th>条数</th></tr>
      </thead>
      <tbody>
        {category_rows_html}
      </tbody>
    </table>
    <h3>Top 10 关键事件</h3>
    <p class="muted">
      这张表不是另挑的：先把 findings 引用到的 timeline 行放进来，不够 10 条再按时间补账号创建、
      Run 键自启动、登录失败。每行都带 <span class="mono">evidence_ref</span>，能回原表对。
    </p>
    <table class="list">
      <colgroup>
        <col style="width:13%"><col style="width:9%"><col style="width:9%">
        <col style="width:15%"><col style="width:30%"><col style="width:24%">
      </colgroup>
      <thead>
        <tr>
          <th>时间（UTC）</th><th>类别</th><th>动作</th><th>对象</th><th>摘要</th><th>来源</th>
        </tr>
      </thead>
      <tbody>
        {top_rows_html}
      </tbody>
    </table>
  </section>

  <section>
    <h2>五、可疑点</h2>
    {findings_html}
    {leads_html}
  </section>

  <section>
    <h2>六、局限与未覆盖</h2>
    <ol class="limits">
      {limits_html}
    </ol>
    <p class="muted">
      这六条是这轮采集的边界。没写进来的，不代表没问题，只是没覆盖到。
    </p>
  </section>

  <section class="appendix">
    <h2>附录　manifest 哈希清单与规则文件哈希</h2>
    <p class="muted">manifest 前 20 行，sha256 只截前 32 位；完整清单在
      <span class="mono">manifest.csv</span>。</p>
    <table class="list">
      <thead>
        <tr><th>target</th><th>status</th><th>bytes</th><th>sha256（截断）</th></tr>
      </thead>
      <tbody>
        {manifest_rows_html}
      </tbody>
    </table>
    <h3>规则文件 SHA-256</h3>
    <table class="list">
      <thead>
        <tr><th>规则文件</th><th>sha256</th></tr>
      </thead>
      <tbody>
        {rule_hash_rows_html or '<tr><td colspan="2" class="empty">manifest 中没有 rule_sha256。</td></tr>'}
      </tbody>
    </table>
    <h3>工具与环境</h3>
    <table class="info">
      <tr><th>工具版本</th><td>{_esc(__version__)}</td><th>Python</th><td>{_esc(platform.python_version())}</td></tr>
      <tr><th>操作系统</th><td>{_esc(os_version)}</td><th>主机名</th><td>{_esc(host)}</td></tr>
      <tr><th>时区</th><td>{_esc(tz)}</td><th>case 目录</th><td class="mono">{_esc(case_dir)}</td></tr>
      <tr><th>审核策略</th><td colspan="3">
        审核策略用 <span class="mono">auditpol /get /category:*</span> 导出，放在
        <span class="mono">scenarios\</span> 下；采集前后的一致性比对放到 Section 12 做。
      </td></tr>
    </table>
  </section>

  <footer>
    溯影 SuyingTrace · 本报告由程序自动生成，仅供应急响应现场记录与人工复核使用。
  </footer>
</body>
</html>
"""


def run_report(case_arg: str, out_arg: str | None = None) -> int:
    r"""report 子命令入口：生成单文件 HTML 报告。

    out_arg 为空时写到 report\case-<case>.html；命令行可用 --out 指定别的路径。
    """
    case_dir = Path(case_arg)
    manifest_path = case_dir / "manifest.csv"

    if not case_dir.is_dir():
        print(f"[错误] case 目录不存在：{case_dir}")
        return 2
    if not manifest_path.is_file():
        print(f"[错误] 找不到 manifest.csv：{manifest_path}")
        return 2

    manifest_rows = _read_csv(manifest_path)
    timeline_rows = _read_csv(case_dir / "timeline.csv")
    findings = _read_csv(case_dir / "findings.csv")
    leads = _read_csv(case_dir / "leads.csv")

    html_text = _build_html(case_dir, manifest_rows, timeline_rows, findings, leads)

    if out_arg:
        out_path = Path(out_arg)
    else:
        out_path = Path("report") / f"case-{case_dir.name}.html"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html_text, encoding="utf-8")

    print(f"报告文件：{out_path}")
    print(f"findings 卡片：{len(findings)} 条；leads：{len(leads)} 条；timeline：{len(timeline_rows)} 行")
    return 0


CSS = """
@page {
  size: A4;
  margin: 14mm 12mm;
}
* {
  box-sizing: border-box;
}
html {
  background: #ffffff;
}
body {
  margin: 0;
  padding: 20px 24px;
  color: #1f2937;
  background: #ffffff;
  font-family: "Microsoft YaHei", "微软雅黑", "SimSun", sans-serif;
  font-size: 10.5pt;
  line-height: 1.6;
}
h1 {
  margin: 0 0 4px 0;
  font-size: 19pt;
  color: #111827;
  letter-spacing: 1px;
}
.subtitle {
  margin: 0 0 14px 0;
  color: #4b5563;
  font-size: 10pt;
}
h2 {
  margin: 22px 0 10px 0;
  padding-left: 8px;
  border-left: 4px solid #1d4ed8;
  font-size: 13pt;
  color: #111827;
}
h3 {
  margin: 18px 0 8px 0;
  font-size: 11pt;
  color: #374151;
}
.disclaimer {
  margin: 10px 0 18px 0;
  padding: 8px 10px;
  border: 1px solid #fdba74;
  border-left: 4px solid #ea580c;
  background: #fff7ed;
  color: #7c2d12;
  font-size: 10pt;
}
table {
  width: 100%;
  border-collapse: collapse;
  margin: 6px 0 10px 0;
}
th, td {
  border: 1px solid #d1d5db;
  padding: 5px 8px;
  text-align: left;
  vertical-align: top;
  word-break: break-word;
}
thead th {
  background: #eef2ff;
  color: #1e3a8a;
  font-weight: 600;
}
table.info th {
  width: 16%;
  background: #f3f4f6;
  color: #374151;
  font-weight: 600;
}
table.kv th {
  width: 16%;
  background: #f9fafb;
  color: #374151;
  font-weight: 600;
}
.num {
  text-align: right;
}
.mono {
  font-family: Consolas, "Courier New", monospace;
  font-size: 9pt;
}
.small {
  font-size: 9pt;
}
.nowrap {
  white-space: nowrap;
}
.card {
  margin: 10px 0;
  padding: 10px 12px;
  border: 1px solid #d1d5db;
  border-radius: 6px;
  background: #ffffff;
  break-inside: avoid;
  page-break-inside: avoid;
}
.card-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px;
  margin-bottom: 8px;
}
.obj {
  font-size: 11.5pt;
  font-weight: 700;
  color: #111827;
  margin-right: 4px;
}
.badge {
  display: inline-block;
  padding: 1px 6px;
  border: 1px solid #cbd5e1;
  border-radius: 999px;
  background: #f8fafc;
  color: #334155;
  font-size: 9pt;
  line-height: 1.5;
}
.badge-rule {
  border-color: #93c5fd;
  background: #eff6ff;
  color: #1d4ed8;
  font-weight: 700;
}
.badge-warn {
  border-color: #fca5a5;
  background: #fef2f2;
  color: #b91c1c;
}
.chip {
  display: inline-block;
  margin: 0 4px 4px 0;
  padding: 1px 6px;
  border: 1px solid #cbd5e1;
  border-radius: 4px;
  background: #f8fafc;
  color: #334155;
  font-size: 9.5pt;
}
.pre {
  white-space: pre-wrap;
}
.muted {
  color: #6b7280;
  font-size: 9.5pt;
}
.empty {
  color: #6b7280;
  padding: 8px 0;
}
.limits {
  margin: 6px 0 10px 0;
  padding-left: 22px;
}
.limits li {
  margin: 4px 0;
}
.appendix {
  margin-top: 8px;
  padding-top: 4px;
  border-top: 1px dashed #d1d5db;
}
footer {
  margin-top: 26px;
  padding-top: 8px;
  border-top: 1px solid #e5e7eb;
  color: #9ca3af;
  font-size: 9pt;
  text-align: center;
}
@media print {
  body {
    padding: 0;
  }
  .card {
    break-inside: avoid;
    page-break-inside: avoid;
  }
  section {
    break-inside: auto;
  }
}
"""