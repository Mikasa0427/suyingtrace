"""OpenForensicRules 规则解析 + 最小校验（只查必填字段，不做语义判断）。

对外主要用 validate_folder(folder)：读目录里的 .yaml 文件，返回统计行、问题列表、文件数。
"""

import re
from collections import Counter
from pathlib import Path

import yaml

# 规范规定的 6 种 source 类型
TYPES = ("FILE", "PATH", "REGISTRY_KEY", "REGISTRY_VALUE", "COMMAND", "WMI")
# 采集器实际支持的 5 类（WMI 不支持，到采集阶段会记 unsupported）
SUPPORT_TYPES = ("FILE", "PATH", "REGISTRY_KEY", "REGISTRY_VALUE", "COMMAND")

# name 的格式：字母数字、首字母大写的驼峰，例如 WindowsAutoRun
NAME_RE = re.compile(r"^[A-Z][A-Za-z0-9]*$")


def _check_list(attrs, key, where, add, warn_empty=True):
    # 检查 attributes 里的某个列表字段：缺失/不是列表记错误，空列表记警告（可关）
    # 返回这个列表本身，不合法时返回 None
    if key not in attrs or attrs[key] is None:
        add("错误", f"{where} 的 attributes 缺少必填字段 {key}")
        return None
    value = attrs[key]
    if not isinstance(value, list):
        add("错误", f"{where} 的 attributes.{key} 必须是列表")
        return None
    if warn_empty and not value:
        add("警告", f"{where} 的 attributes.{key} 是空列表")
    return value


def _check_attributes(stype, attrs, where, add):
    # 按 source 类型检查 attributes 的必填字段：
    #   FILE/PATH -> paths；REGISTRY_KEY -> keys；
    #   REGISTRY_VALUE -> key_value_pairs（每项 {key, value}）；
    #   COMMAND -> cmd + args；WMI -> base_object + query
    if attrs is None:
        add("错误", f"{where} 缺少必填字段 attributes")
        return
    if not isinstance(attrs, dict):
        add("错误", f"{where} 的 attributes 不是键值对结构")
        return

    if stype in ("FILE", "PATH"):
        _check_list(attrs, "paths", where, add)
    elif stype == "REGISTRY_KEY":
        _check_list(attrs, "keys", where, add)
    elif stype == "REGISTRY_VALUE":
        pairs = _check_list(attrs, "key_value_pairs", where, add)
        if pairs is None:
            return
        # 每个元素都得是 {key, value} 结构
        for j, item in enumerate(pairs, 1):
            if not isinstance(item, dict):
                add("错误", f"{where} 的 attributes.key_value_pairs 第 {j} 项不是 key/value 结构")
                continue
            if not item.get("key"):
                add("错误", f"{where} 的 attributes.key_value_pairs 第 {j} 项缺少 key")
            if "value" not in item or item["value"] is None:
                add("错误", f"{where} 的 attributes.key_value_pairs 第 {j} 项缺少 value")
    elif stype == "COMMAND":
        # cmd 必须是非空字符串；args 允许是空列表，所以不告警
        if "cmd" not in attrs or attrs["cmd"] is None:
            add("错误", f"{where} 的 attributes 缺少必填字段 cmd")
        elif not isinstance(attrs["cmd"], str) or not attrs["cmd"].strip():
            add("错误", f"{where} 的 attributes.cmd 必须是非空字符串")
        _check_list(attrs, "args", where, add, warn_empty=False)
    elif stype == "WMI":
        # base_object 可以是空字符串，字段在就行
        if "base_object" not in attrs or attrs["base_object"] is None:
            add("错误", f"{where} 的 attributes 缺少必填字段 base_object")
        if "query" not in attrs or attrs["query"] is None:
            add("错误", f"{where} 的 attributes 缺少必填字段 query")
        elif not isinstance(attrs["query"], str) or not attrs["query"].strip():
            add("错误", f"{where} 的 attributes.query 必须是非空字符串")


def _validate_artifact(doc, file_name, index, problems):
    # 校验一个 artifact（一段 YAML 文档），返回统计表里的一行 dict
    # add(级别, 描述)：把问题记进 problems，文件名字在最后打印时统一加
    def add(level, msg):
        problems.append((file_name, level, msg))

    # name：必填，且为字母数字组成的首字母大写驼峰
    raw_name = doc.get("name")
    if raw_name is None or (isinstance(raw_name, str) and not raw_name.strip()):
        add("错误", f"第 {index} 段缺少必填字段 name")
    elif not isinstance(raw_name, str) or not NAME_RE.match(raw_name):
        add("错误", f"第 {index} 段的 name 不符合字母数字首字母大写驼峰：{raw_name!r}")

    if isinstance(raw_name, str) and raw_name.strip():
        artifact = raw_name.strip()
    else:
        artifact = f"（第 {index} 段未命名）"
    where = f"第 {index} 段（{artifact}）"

    # version：必填
    version = doc.get("version")
    if version is None or (isinstance(version, str) and not version.strip()):
        add("错误", f"{where} 缺少必填字段 version")

    # sources：必填且非空列表；不是列表就当成空列表，后面照常往下统计
    sources = doc.get("sources")
    if sources is None:
        add("错误", f"{where} 缺少必填字段 sources")
    elif not isinstance(sources, list):
        add("错误", f"{where} 的 sources 必须是列表")
    elif not sources:
        add("错误", f"{where} 的 sources 是空列表")
    if not isinstance(sources, list):
        sources = []

    # 逐个 source 检查 type / supported_os / attributes，顺便数一下各类型有几个
    counts = Counter()
    for i, src in enumerate(sources, 1):
        swhere = f"{where} 第 {i} 个 source"
        if not isinstance(src, dict):
            add("错误", f"{swhere} 不是键值对结构")
            continue

        stype = src.get("type")
        if not isinstance(stype, str) or not stype.strip():
            add("错误", f"{swhere} 缺少必填字段 type")
            counts["（未填）"] += 1
        else:
            counts[stype] += 1
            if stype not in TYPES:
                add("错误", f"{swhere} 的 type 不在 6 种类型内：{stype!r}")

        os_value = src.get("supported_os")
        if os_value is None or (isinstance(os_value, str) and not os_value.strip()):
            add("错误", f"{swhere} 缺少必填字段 supported_os")

        # type 合法才查 attributes（类型未知就没法知道该有哪些字段）
        if isinstance(stype, str) and stype in TYPES:
            _check_attributes(stype, src.get("attributes"), swhere, add)

    # 统计表后两列：各类型数量文本、是否都属于支持的 5 类（出现 WMI 就标「否」）
    if counts:
        types_text = "、".join(f"{t}×{n}" for t, n in counts.items())
        bad = [t for t in counts if t not in SUPPORT_TYPES]
        scope = "是" if not bad else "否（" + "、".join(f"{t} 不支持" for t in bad) + "）"
    else:
        types_text = "—"
        scope = "—"

    return {
        "file": file_name,
        "artifact": artifact,
        "sources": len(sources),
        "types": types_text,
        "scope": scope,
    }


def validate_folder(folder):
    # 扫描目录下所有 .yaml / .yml（按文件名排序），返回 (统计行, 问题列表, 文件数)
    folder = Path(folder)
    files = sorted(
        [p for p in folder.iterdir() if p.is_file() and p.suffix.lower() in (".yaml", ".yml")],
        key=lambda p: p.name.lower(),
    )
    rows = []
    problems = []

    for path in files:
        fname = path.name
        # 读文件；utf-8-sig 可以兼容带 BOM 的 UTF-8 文件
        try:
            text = path.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as e:
            problems.append((fname, "错误", f"读取文件失败：{e}"))
            continue

        try:
            # 一个文件可能有多个 artifact，用 --- 分隔；空文档（None）跳过
            docs = [d for d in yaml.safe_load_all(text) if d is not None]
        except yaml.YAMLError as e:
            # 解析失败时只把 行号/列号 + 原因 压成一行，免得刷屏
            mark = getattr(e, "problem_mark", None)
            detail = getattr(e, "problem", None) or str(e).splitlines()[0]
            if mark is not None:
                detail = f"第 {mark.line + 1} 行第 {mark.column + 1} 列：{detail}"
            problems.append((fname, "错误", f"YAML 解析失败：{detail}"))
            continue

        if not docs:
            problems.append((fname, "错误", "文件里没有 artifact"))
            continue

        # 一段文档 = 一个 artifact；不是键值对结构的段落直接报错跳过
        for idx, doc in enumerate(docs, 1):
            if not isinstance(doc, dict):
                problems.append((fname, "错误", f"第 {idx} 段不是键值对结构"))
                continue
            rows.append(_validate_artifact(doc, fname, idx, problems))

    return rows, problems, len(files)