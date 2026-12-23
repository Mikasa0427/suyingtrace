"""collect 子命令：按规则文件把证据采集到 case 目录。

用法：
    python -m suyingtrace collect -C rules\\win_p0 --case cases\\s_probe
    python -m suyingtrace collect -C rules\\win_p0\\AutoRun.yaml --case cases\\s1

支持的 5 类 source：FILE / PATH / REGISTRY_KEY / REGISTRY_VALUE / COMMAND；
WMI 不支持，只在 manifest.csv 里记一行 unsupported，不会报错退出。
"""

import csv
import ctypes
import getpass
import glob
import hashlib
import io
import os
import re
import socket
import subprocess
import winreg
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from . import policy

# 三个上限（手册里的硬约束，以后要调只改这里）
TIMEOUT_SEC = 120                    # 单条命令最多跑 120 秒，超了记 timeout
MAX_STDOUT_BYTES = 20 * 1024 * 1024  # 单条命令 stdout 最多留 20MB，超了截断并记 truncated=1
MAX_HASH_BYTES = 200 * 1024 * 1024   # PATH 里超过 200MB 的文件只记信息、不算哈希

# manifest.csv 的表头：前 17 列是手册定的，最后加一列 truncated（没截断就写 0）
MANIFEST_COLUMNS = [
    "case_id", "host", "collector_user", "is_admin",
    "start_utc", "end_utc", "tz",
    "rule_file", "rule_sha256",
    "artifact", "source_type", "target",
    "status", "bytes", "sha256", "stored_path", "error",
    "truncated",
]

# 两种证据表的表头
REGISTRY_HEADER = ["键路径", "值名", "类型", "数据"]
PATH_HEADER = ["路径", "大小", "修改时间(UTC)", "sha256", "备注"]

# winreg 读出来的值类型是数字，这里换成好认的名字
REG_TYPE_NAMES = {
    0: "REG_NONE", 1: "REG_SZ", 2: "REG_EXPAND_SZ", 3: "REG_BINARY",
    4: "REG_DWORD", 5: "REG_DWORD_BIG_ENDIAN", 6: "REG_LINK",
    7: "REG_MULTI_SZ", 8: "REG_RESOURCE_LIST",
    9: "REG_FULL_RESOURCE_DESCRIPTOR", 10: "REG_RESOURCE_REQUIREMENTS_LIST",
    11: "REG_QWORD",
}

# 注册表根键：规则里写的是 HKEY_... 全称，顺手也认 HKLM 这种缩写
ROOT_KEYS = {
    "HKEY_LOCAL_MACHINE": winreg.HKEY_LOCAL_MACHINE, "HKLM": winreg.HKEY_LOCAL_MACHINE,
    "HKEY_CURRENT_USER": winreg.HKEY_CURRENT_USER, "HKCU": winreg.HKEY_CURRENT_USER,
    "HKEY_USERS": winreg.HKEY_USERS, "HKU": winreg.HKEY_USERS,
    "HKEY_CLASSES_ROOT": winreg.HKEY_CLASSES_ROOT, "HKCR": winreg.HKEY_CLASSES_ROOT,
    "HKEY_CURRENT_CONFIG": winreg.HKEY_CURRENT_CONFIG, "HKCC": winreg.HKEY_CURRENT_CONFIG,
}

# 匹配 %%变量名%% 这种占位符
VAR_RE = re.compile(r"%%([a-zA-Z0-9_]+)%%")


# ---------- 小工具：时间 / 权限 / 哈希 ----------

def _utc_now():
    # 统一用 2026-12-23T08:30:00Z 这种格式（Section 5 的时间线也要求这种）
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _local_tz_text():
    # 把本机时区写成 UTC+08:00 这种样子
    offset = datetime.now().astimezone().utcoffset() or timedelta(0)
    seconds = int(offset.total_seconds())
    sign = "+" if seconds >= 0 else "-"
    seconds = abs(seconds)
    return f"UTC{sign}{seconds // 3600:02d}:{(seconds % 3600) // 60:02d}"


def _is_admin():
    # 问 Windows：当前进程是不是管理员权限
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path):
    # 算文件指纹：1MB 一块地读，大文件也不会一下把内存撑爆
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------- 写文件：只许写进 case 目录，而且不覆盖 ----------

def _resolve_in_case(case_dir, rel_path):
    """把相对路径解析到 case 目录内；越界或指向 case 本身一律拒绝。"""
    case_root = Path(case_dir).resolve()
    p = Path(rel_path)
    target = (p if p.is_absolute() else case_root / p).resolve()
    try:
        target.relative_to(case_root)
    except ValueError:
        raise ValueError(f"拒绝写入：路径跑到 case 目录外面了：{rel_path}")
    if target == case_root:
        raise ValueError(f"拒绝写入：不能直接写 case 目录本身：{rel_path}")
    return target


def _new_output_path(case_dir, rel_path):
    """兼容旧调用：返回一个当前不存在的路径（但不创建文件）。"""
    target = _resolve_in_case(case_dir, rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    candidate = target
    n = 1
    while candidate.exists():
        candidate = target.with_name(f"{target.stem}_{n}{target.suffix}")
        n += 1
    return candidate


def safe_write(case_dir, rel_path, data):
    """严格独占写入：路径必须在 case 内，目标已存在就抛 FileExistsError，绝不覆盖。"""
    target = _resolve_in_case(case_dir, rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(target, "xb") as f:
        f.write(data)
    rel = os.path.relpath(target, Path(case_dir).resolve())
    return rel, len(data), _sha256_bytes(data)


def safe_write_unique(case_dir, rel_path, data):
    """调用方换名策略：重名时依次尝试 name_1、name_2……直到写入成功。"""
    base = Path(rel_path)
    candidate = base
    n = 1
    while True:
        try:
            return safe_write(case_dir, candidate, data)
        except FileExistsError:
            candidate = base.with_name(f"{base.stem}_{n}{base.suffix}")
            n += 1


def check_export_target(case_dir, rel_path):
    """reg export / wevtutil epl 执行前预检：目标必须在 case 内且尚不存在。"""
    target = _resolve_in_case(case_dir, rel_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        raise FileExistsError(f"导出目标已存在，拒绝覆盖：{target}")
    return target


def save_csv(case_dir, rel_path, header, rows):
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    writer.writerow(header)
    writer.writerows(rows)
    data = buf.getvalue().encode("utf-8-sig")
    return safe_write_unique(case_dir, rel_path, data)



def _result(status, target, error="", stored_path="", size="", sha256="", truncated=0):
    # 一次具体采集的结果，后面直接拿来拼 manifest 的一行
    return {
        "status": status, "target": target, "error": error,
        "stored_path": stored_path, "size": size, "sha256": sha256,
        "truncated": truncated,
    }


# ---------- 用户列表 + 变量展开（%%users_sid%% 之类） ----------

def get_user_profiles():
    """读注册表 ProfileList，拿到本机所有真实用户的配置信息。

    返回 [{"sid": 用户SID, "profile": 配置目录, "username": 用户名}, ...]。
    只取 S-1-5-21- 开头的 SID（本机账号）；S-1-5-18/19/20 是 SYSTEM 等系统账户，跳过。
    """
    profiles = []
    try:
        root = winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList",
        )
    except OSError:
        return profiles

    i = 0
    while True:
        try:
            sid = winreg.EnumKey(root, i)
        except OSError:
            break
        i += 1
        if not sid.startswith("S-1-5-21-"):
            continue
        try:
            with winreg.OpenKey(root, sid) as sub:
                profile, _ = winreg.QueryValueEx(sub, "ProfileImagePath")
        except OSError:
            continue
        profile = os.path.expandvars(str(profile))
        profiles.append({
            "sid": sid,
            "profile": profile,
            "username": os.path.basename(profile.rstrip("\\")),
        })

    root.Close()
    return profiles


def _environ_values(name):
    # environ_xxx 里的 xxx 换成 Windows 环境变量名去取；取不到返回 []
    upper = name.upper()
    # 几个名字对不上的单独照顾
    if upper == "PROGRAMFILESX86":
        names = ["PROGRAMFILES(X86)", "PROGRAMFILES"]
    elif upper == "PROGRAMDATA":
        names = ["PROGRAMDATA", "ALLUSERSPROFILE"]
    elif upper == "ALLUSERSAPPDATA":
        names = ["ALLUSERSPROFILE", "PROGRAMDATA"]
    else:
        names = [upper]
    for env_name in names:
        value = os.environ.get(env_name)
        if value:
            return [value]
    return []


def _current_user_sid(profiles):
    # 当前用户的 SID：在用户列表里找配置目录和环境变量 USERPROFILE 相同的那个
    home = os.environ.get("USERPROFILE", "")
    for p in profiles:
        if os.path.normcase(p["profile"]) == os.path.normcase(home):
            return p["sid"]
    return ""


def _resolve_variable(name, profiles):
    """把一个 %%变量名%% 换成取值列表，返回 (列表, 错误说明)。

    为什么是列表：有的变量代表好几个用户，比如 %%users_sid%% 每个用户一条。
    """
    if name.startswith("environ_"):
        values = _environ_values(name[len("environ_"):])
        if not values:
            return [], f"环境变量不存在（{name}）"
        return values, ""

    if name.startswith("users_"):
        attr = name[len("users_"):]
        values = []
        for p in profiles:
            if attr == "sid":
                values.append(p["sid"])
            elif attr == "userprofile":
                values.append(p["profile"])
            elif attr == "username":
                values.append(p["username"])
            elif attr == "appdata":
                values.append(p["profile"] + r"\AppData\Roaming")
            elif attr == "localappdata":
                values.append(p["profile"] + r"\AppData\Local")
            elif attr == "temp":
                values.append(p["profile"] + r"\AppData\Local\Temp")
        if not values:
            return [], f"找不到对应的用户（{name}）"
        return values, ""

    if name.startswith("current_user_"):
        attr = name[len("current_user_"):]
        mapping = {
            "userprofile": os.environ.get("USERPROFILE", ""),
            "appdata": os.environ.get("APPDATA", ""),
            "localappdata": os.environ.get("LOCALAPPDATA", ""),
            "temp": os.environ.get("TEMP") or os.environ.get("TMP", ""),
            "username": os.environ.get("USERNAME", ""),
        }
        if attr == "sid":
            value = _current_user_sid(profiles)
        else:
            value = mapping.get(attr, "")
        if not value:
            return [], f"当前用户没有这个值（{name}）"
        return [value], ""

    return [], f"不认识的变量（{name}）"


def expand_template(text, profiles):
    """把字符串里所有 %%变量%% 展开成真实值，返回 (结果列表, 错误说明列表)。

    一个变量有多个取值时会展开成多份（比如每个用户一份）。
    """
    results = [""]
    pos = 0
    for m in VAR_RE.finditer(text):
        var_name = m.group(1).lower()
        values, err = _resolve_variable(var_name, profiles)
        if err:
            return [], [f"变量 %%{m.group(1)}%% 展开失败：{err}"]
        prefix = text[pos:m.start()]
        # 前面已经拼好的每种结果，都接上当前变量的每个取值
        results = [r + prefix + v for r in results for v in values]
        pos = m.end()

    tail = text[pos:]
    return [r + tail for r in results], []


def expand_fs_targets(raw_path, profiles):
    """展开变量和 * 通配符，得到实际要处理的文件/目录路径。返回 (列表, 错误说明)。

    没有通配符时原样返回（存不存在交给后面的采集函数判断）。
    """
    values, errs = expand_template(raw_path, profiles)
    if errs:
        return [], "；".join(errs)

    results = []
    for value in values:
        if "*" in value or "?" in value:
            # 通配符：让 glob 去找实际匹配到的路径
            results.extend(sorted(glob.glob(value)))
        else:
            results.append(value)

    if not results:
        return [], "通配符没有匹配到任何路径"
    return results, ""


# ---------- 注册表的小工具 ----------

def split_reg_path(key_path):
    """把 "HKEY_USERS\\S-1-...\\SOFTWARE\\Run" 拆成 (根键句柄, 剩下的子路径)。

    根键不认识就返回 (None, 原字符串)。
    """
    path = key_path.strip().replace("/", "\\").strip("\\")
    root_name, _, rest = path.partition("\\")
    root = ROOT_KEYS.get(root_name.upper())
    if root is None:
        return None, path
    return root, rest


def reg_open(key_path):
    """只读打开一个注册表键。

    找不到会抛 FileNotFoundError，没权限会抛 PermissionError，和 winreg 一样。
    """
    root, sub = split_reg_path(key_path)
    if root is None:
        raise FileNotFoundError(f"不认识的注册表根键：{key_path}")
    return winreg.OpenKey(root, sub, 0, winreg.KEY_READ)


def reg_error(e):
    # 把打开注册表时的异常翻译成 (status, 中文原因)
    if isinstance(e, PermissionError):
        return "denied", "无权限访问注册表（这个键可能只有 SYSTEM 能读，或需要管理员权限）"
    if isinstance(e, FileNotFoundError):
        return "missing", "注册表键不存在"
    return "missing", f"打开注册表键失败：{e}"


def _reg_subkey_names(key_path):
    # 列出某个键下面所有子键的名字；键打不开（不存在/没权限）就当没有子键
    try:
        h = reg_open(key_path)
    except OSError:
        return []
    names = []
    i = 0
    while True:
        try:
            names.append(winreg.EnumKey(h, i))
        except OSError:
            break
        i += 1
    h.Close()
    return names


def _reg_wildcard_walk(key_path):
    # 带 * 的注册表路径逐层往下走：碰到 * 就把这一层的子键全列出来继续
    path = key_path.strip().strip("\\")
    root_name, _, sub = path.partition("\\")
    parts = [p for p in sub.split("\\") if p]

    found = []

    def walk(prefix, rest):
        if not rest:
            # 走到头了，确认这个键真的能打开，再收下
            try:
                reg_open(prefix).Close()
                found.append(prefix)
            except OSError:
                pass
            return
        head, tail = rest[0], rest[1:]
        if head == "*":
            for child in _reg_subkey_names(prefix):
                walk(prefix + "\\" + child, tail)
        else:
            walk(prefix + "\\" + head, tail)

    walk(root_name, parts)
    return found


def expand_reg_targets(key_tpl):
    """把一条注册表键模板变成实际要采集的键列表，返回 (键列表, 错误说明)。

    没有 * 的原样返回（存不存在交给采集函数判断）；
    有 * 的展开成所有匹配到的键。
    """
    key_tpl = key_tpl.strip().rstrip("\\")
    if "*" not in key_tpl:
        return [key_tpl], ""
    keys = _reg_wildcard_walk(key_tpl)
    if not keys:
        return [], "通配符没有匹配到任何注册表键（键不存在或没有权限）"
    return keys, ""


def _fmt_reg_data(data):
    # 把注册表值的数据变成好读的字符串
    if isinstance(data, bytes):
        return data.hex()
    if isinstance(data, list):
        # REG_MULTI_SZ 是一串字符串，用 " | " 连起来
        return " | ".join(str(x) for x in data)
    return str(data)


def _walk_reg_values(h, key_path, rows):
    # 先收当前这个键自己的值，再递归进它的每个子键
    i = 0
    while True:
        try:
            name, data, typ = winreg.EnumValue(h, i)
        except OSError:
            break
        i += 1
        rows.append([
            key_path,
            name if name else "(默认)",
            REG_TYPE_NAMES.get(typ, f"REG_TYPE_{typ}"),
            _fmt_reg_data(data),
        ])

    j = 0
    while True:
        try:
            child = winreg.EnumKey(h, j)
        except OSError:
            break
        j += 1
        try:
            with winreg.OpenKey(h, child) as ch:
                _walk_reg_values(ch, key_path + "\\" + child, rows)
        except OSError as e:
            # 子键打不开也别崩，记一行说明
            rows.append([key_path + "\\" + child, "(子键打不开)", "", str(e)])


def collect_reg_key(case_dir, artifact, seq, key):
    # 采集一个具体的注册表键：键下所有值（含子键里的值）写成一个 CSV
    try:
        h = reg_open(key)
    except OSError as e:
        status, msg = reg_error(e)
        return _result(status, key, error=msg)

    rows = []
    try:
        _walk_reg_values(h, key, rows)
    except OSError as e:
        h.Close()
        status = "denied" if isinstance(e, PermissionError) else "missing"
        return _result(status, key, error=f"读取注册表键失败：{e}")
    h.Close()

    rel = os.path.join("raw", artifact, f"{seq:03d}_REGISTRY_KEY.csv")
    stored, size, sha = save_csv(case_dir, rel, REGISTRY_HEADER, rows)
    return _result("ok", key, stored_path=stored, size=size, sha256=sha)


def collect_reg_value(case_dir, artifact, seq, key, value_name):
    # 采集一个具体的「键 + 值名」：只导出这一个值，写成一行的 CSV
    target = f"{key} :: {value_name}"
    try:
        h = reg_open(key)
    except OSError as e:
        status, msg = reg_error(e)
        return _result(status, target, error=msg)

    try:
        data, typ = winreg.QueryValueEx(h, value_name)
    except FileNotFoundError:
        return _result("missing", target, error=f"值不存在：{value_name}")
    except OSError as e:
        status = "denied" if isinstance(e, PermissionError) else "missing"
        return _result(status, target, error=f"读取值失败：{e}")
    finally:
        h.Close()

    row = [key, value_name, REG_TYPE_NAMES.get(typ, f"REG_TYPE_{typ}"), _fmt_reg_data(data)]
    rel = os.path.join("raw", artifact, f"{seq:03d}_REGISTRY_VALUE.csv")
    stored, size, sha = save_csv(case_dir, rel, REGISTRY_HEADER, [row])
    return _result("ok", target, stored_path=stored, size=size, sha256=sha)


# ---------- FILE / PATH ----------

def collect_file(case_dir, src):
    # 采集一个具体文件：复制到 case\raw\files\盘符\原相对路径，同时算 sha256
    src_path = Path(src)
    if not src_path.exists():
        return _result("missing", src, error="文件不存在")
    if src_path.is_dir():
        return _result("missing", src, error="目标是目录，不是文件")

    # 放到 raw\files\C\Windows\Tasks\SchedLgU.txt 这种位置：
    # 盘符单独当一层目录（Windows 文件名里不能有冒号），后面保留原相对路径
    drive = src_path.drive.rstrip(":")
    inside = str(src_path)[len(src_path.anchor):].lstrip("\\")
    rel = os.path.join("raw", "files", drive, inside)

    try:
        full = _new_output_path(case_dir, rel)
    except ValueError as e:
        return _result("missing", src, error=str(e))

    h = hashlib.sha256()
    size = 0
    try:
        with open(src_path, "rb") as fin, open(full, "xb") as fout:
            while True:
                chunk = fin.read(1024 * 1024)
                if not chunk:
                    break
                fout.write(chunk)
                h.update(chunk)
                size += len(chunk)
    except PermissionError:
        # 删掉刚建出来的半截文件，不留垃圾
        if full.exists():
            full.unlink()
        return _result("denied", src, error="无权限读取文件（需要管理员权限）")
    except OSError as e:
        if full.exists():
            full.unlink()
        return _result("missing", src, error=f"复制文件失败：{e}")

    stored = os.path.relpath(full, Path(case_dir).resolve())
    return _result("ok", src, stored_path=stored, size=size, sha256=h.hexdigest())


def collect_directory(case_dir, artifact, seq, path):
    # 采集一个目录：递归列出所有文件，写成 CSV（路径、大小、修改时间、sha256）
    if not os.path.exists(path):
        return _result("missing", path, error="目录不存在")
    if not os.path.isdir(path):
        return _result("missing", path, error="路径不是目录")

    rows = []
    # onerror 给个空函数：某个子目录没权限就跳过，别让整次采集崩掉
    for cur, dirnames, filenames in os.walk(path, onerror=lambda e: None):
        dirnames.sort()
        filenames.sort()
        for name in filenames:
            full = os.path.join(cur, name)
            try:
                st = os.stat(full)
            except OSError as e:
                rows.append([full, "", "", "", f"读不到文件信息：{e}"])
                continue

            mtime = datetime.fromtimestamp(st.st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            sha = ""
            note = ""
            if st.st_size > MAX_HASH_BYTES:
                note = "超过200MB，未计算哈希"
            else:
                try:
                    sha = _sha256_file(full)
                except OSError as e:
                    note = f"哈希失败：{e}"
            rows.append([full, str(st.st_size), mtime, sha, note])

    rel = os.path.join("raw", artifact, f"{seq:03d}_PATH.csv")
    stored, size, sha = save_csv(case_dir, rel, PATH_HEADER, rows)
    return _result("ok", path, stored_path=stored, size=size, sha256=sha)


# ---------- COMMAND ----------

def _decode_output(b):
    # 命令行输出在中文 Windows 上多半是 GBK：先按 UTF-8 试，不行再按 GBK，最后兜底
    for enc in ("utf-8", "gbk"):
        try:
            return b.decode(enc)
        except UnicodeDecodeError:
            continue
    return b.decode("utf-8", errors="replace")


def run_command(case_dir, artifact, seq, cmd, args):
    # 执行一条已经在白名单里的命令，把 stdout / stderr / 退出码写进一个 txt 文件
    target = " ".join([cmd] + args)
    truncated = 0
    error = ""

    # reg export / wevtutil epl 会直接写文件：执行前先做路径边界与不覆盖校验
    prog_name = os.path.basename(str(cmd)).lower()
    if prog_name.endswith(".exe"):
        prog_name = prog_name[:-4]
    args_lower = [str(a).lower() for a in args]
    export_out = None
    if prog_name == "wevtutil" and len(args) == 3 and args_lower[0] == "epl":
        export_out = args[2]
    elif prog_name == "reg" and len(args) in (3, 4) and args_lower[0] == "export":
        export_out = args[2]

    if export_out is not None:
        try:
            check_export_target(case_dir, export_out)
        except FileExistsError as e:
            return _result("denied", target, error=f"写盘拒绝：{e}")
        except ValueError as e:
            return _result("denied", target, error=f"写盘拒绝：{e}")

    try:
        # shell=False + 参数数组：不经过 cmd.exe，参数不会被当成命令注入
        proc = subprocess.run([cmd] + args, shell=False, capture_output=True, timeout=TIMEOUT_SEC)
        out = proc.stdout or b""
        err = proc.stderr or b""
        code = proc.returncode
        status = "ok"
    except subprocess.TimeoutExpired as e:
        # 超时：已经拿到的部分输出也留下来，状态记 timeout
        out = e.stdout or b""
        err = e.stderr or b""
        code = None
        status = "timeout"
        error = f"执行超时（超过 {TIMEOUT_SEC} 秒），已强制结束"
    except FileNotFoundError:
        return _result("missing", target, error=f"找不到程序：{cmd}")
    except OSError as e:
        return _result("missing", target, error=f"执行失败：{e}")

    # stdout 超过 20MB 就截断，并记 truncated=1
    if len(out) > MAX_STDOUT_BYTES:
        out = out[:MAX_STDOUT_BYTES]
        truncated = 1

    text = (
        f"命令：{target}\n"
        + f"退出码：{'无（超时）' if code is None else code}\n"
        + f"截断：{'是（stdout 超过 20MB）' if truncated else '否'}\n"
        + "===== stdout =====\n" + _decode_output(out) + "\n"
        + "===== stderr =====\n" + _decode_output(err) + "\n"
    )
    data = text.encode("utf-8", errors="replace")

    # 文件名里带上程序名，方便肉眼认：001_COMMAND_sc.txt
    prog = os.path.basename(cmd).lower()
    if prog.endswith(".exe"):
        prog = prog[:-4]
    prog = re.sub(r"[^a-z0-9_-]", "_", prog) or "cmd"
    rel = os.path.join("raw", artifact, f"{seq:03d}_COMMAND_{prog}.txt")
    stored, size, sha = safe_write_unique(case_dir, rel, data)
    return _result(status, target, error=error, stored_path=stored, size=size, sha256=sha, truncated=truncated)



# ---------- 按 source 类型分派 ----------

def _next_seq(counters, artifact):
    # 每个 artifact 自己的编号：raw\<artifact>\001_xxx.csv、002_xxx.csv ……
    counters[artifact] = counters.get(artifact, 0) + 1
    return counters[artifact]


def collect_source(case_dir, artifact, stype, attrs, profiles, counters):
    """处理一个 source，返回结果列表（每个具体目标一条，正好对应 manifest 的一行）。"""
    results = []
    if not isinstance(attrs, dict):
        attrs = {}

    if stype in ("FILE", "PATH"):
        for raw in attrs.get("paths") or []:
            paths, err = expand_fs_targets(str(raw), profiles)
            if err:
                results.append(_result("missing", str(raw), error=err))
                continue
            for p in paths:
                if stype == "FILE":
                    results.append(collect_file(case_dir, p))
                else:
                    seq = _next_seq(counters, artifact)
                    results.append(collect_directory(case_dir, artifact, seq, p))

    elif stype == "REGISTRY_KEY":
        for raw in attrs.get("keys") or []:
            values, errs = expand_template(str(raw), profiles)
            if errs:
                results.append(_result("missing", str(raw), error="；".join(errs)))
                continue
            for tpl in values:
                keys, err = expand_reg_targets(tpl)
                if err:
                    results.append(_result("missing", tpl.strip().rstrip("\\"), error=err))
                    continue
                for key in keys:
                    seq = _next_seq(counters, artifact)
                    results.append(collect_reg_key(case_dir, artifact, seq, key))

    elif stype == "REGISTRY_VALUE":
        for pair in attrs.get("key_value_pairs") or []:
            if not isinstance(pair, dict):
                results.append(_result("missing", str(pair), error="key_value_pairs 里有一项不是键值对"))
                continue
            raw_key = str(pair.get("key", ""))
            value_name = str(pair.get("value", ""))
            values, errs = expand_template(raw_key, profiles)
            if errs:
                results.append(_result("missing", f"{raw_key} :: {value_name}", error="；".join(errs)))
                continue
            for tpl in values:
                key_tpl = tpl.strip().rstrip("\\")
                keys, err = expand_reg_targets(key_tpl)
                if err:
                    results.append(_result("missing", f"{key_tpl} :: {value_name}", error=err))
                    continue
                for key in keys:
                    seq = _next_seq(counters, artifact)
                    results.append(collect_reg_value(case_dir, artifact, seq, key, value_name))

    elif stype == "COMMAND":
        cmd = str(attrs.get("cmd", "")).strip()
        args = [str(a) for a in (attrs.get("args") or [])]
        target = " ".join([cmd] + args)
        if not cmd:
            results.append(_result("missing", target, error="规则里缺少 cmd"))
        else:
            # 先问 policy：这个程序在不在白名单里
            allowed, reason = policy.check(cmd, args)
            if not allowed:
                results.append(_result("denied", target, error=reason))
            else:
                seq = _next_seq(counters, artifact)
                results.append(run_command(case_dir, artifact, seq, cmd, args))

    elif stype == "WMI":
        query = str(attrs.get("query", ""))
        results.append(_result("unsupported", query, error="WMI 暂不支持，未采集"))

    else:
        results.append(_result("unsupported", str(stype), error=f"不支持的 source 类型：{stype}"))

    return results


def make_manifest_row(run, rule_file, rule_sha, artifact, source_type, res):
    # run 是整次采集共用的信息；res 是 collect_source 里的一条采集结果
    return {
        "case_id": run["case_id"],
        "host": run["host"],
        "collector_user": run["collector_user"],
        "is_admin": run["is_admin"],
        "start_utc": "",
        "end_utc": "",
        "tz": run["tz"],
        "rule_file": rule_file,
        "rule_sha256": rule_sha,
        "artifact": artifact,
        "source_type": source_type,
        "target": res["target"],
        "status": res["status"],
        "bytes": "" if res["size"] == "" else str(res["size"]),
        "sha256": res["sha256"],
        "stored_path": res["stored_path"],
        "error": res["error"],
        "truncated": str(res["truncated"]),
    }


def supplement(case_dir):
    """结构化补充采集：服务注册表 + 任务 XML。返回清单行所需的 (artifact, source_type, res)。"""
    from . import supplement as supplement_mod
    return supplement_mod.run_supplement(case_dir)



def _load_rule_files(rules_path):
    # rules_path 可以是目录，也可以是单个 yaml；返回文件列表（按文件名排序）
    p = Path(rules_path)
    if p.is_file():
        return [p]
    if p.is_dir():
        files = [f for f in p.iterdir() if f.is_file() and f.suffix.lower() in (".yaml", ".yml")]
        return sorted(files, key=lambda f: f.name.lower())
    return []


def run_collect(rules_path, case_arg):
    """collect 子命令的入口。返回进程退出码：0 正常跑完，2 出错没跑。"""
    files = _load_rule_files(rules_path)
    if not files:
        print(f"[错误] 没有找到规则文件：{rules_path}")
        return 2

    case_dir = Path(case_arg).resolve()

    # 自动建好 case 目录结构（已经有了就直接沿用）
    case_dir.mkdir(parents=True, exist_ok=True)
    (case_dir / "raw").mkdir(exist_ok=True)
    (case_dir / "supplement").mkdir(exist_ok=True)
    (case_dir / "raw" / "tasks").mkdir(exist_ok=True)
    # 把当前 case 目录告诉策略模块，供 wevtutil epl / reg export 校验输出路径
    policy.set_case_dir(case_dir)


    admin = _is_admin()
    run = {
        "case_id": case_dir.name,
        "host": socket.gethostname(),
        "collector_user": os.environ.get("USERNAME") or getpass.getuser(),
        "is_admin": "Y" if admin else "N",
        "tz": _local_tz_text(),
    }
    start_utc = _utc_now()
    profiles = get_user_profiles()

    print("=== 溯影 SuyingTrace 采集 ===")
    print(f"case 目录：{case_dir}")
    print(f"规则文件：{len(files)} 个")
    print(f"用户：{run['collector_user']}    管理员：{run['is_admin']}")
    if not admin:
        print("[警告] 当前不是管理员权限！有些注册表键和系统目录会读不到（记成 denied/missing）。")
        print("       请用「以管理员身份运行」的 PowerShell 重新跑一遍。")

    rows = []
    counters = {}

    for rule_file in files:
        raw_bytes = rule_file.read_bytes()
        rule_sha = _sha256_bytes(raw_bytes)
        try:
            docs = [d for d in yaml.safe_load_all(raw_bytes.decode("utf-8-sig")) if d is not None]
        except (yaml.YAMLError, UnicodeDecodeError) as e:
            print(f"[跳过] {rule_file.name} 解析失败：{e}")
            continue

        for doc in docs:
            if not isinstance(doc, dict):
                continue
            artifact = str(doc.get("name") or rule_file.stem)
            for source in doc.get("sources") or []:
                if not isinstance(source, dict):
                    continue
                stype = str(source.get("type", ""))
                attrs = source.get("attributes") or {}
                results = collect_source(case_dir, artifact, stype, attrs, profiles, counters)
                for res in results:
                    rows.append(make_manifest_row(run, rule_file.name, rule_sha, artifact, stype, res))

    # 结构化补充采集：服务注册表 + 任务 XML
    supplement_sha = _sha256_file(Path(__file__).with_name("supplement.py"))
    for artifact, stype, res in supplement(case_dir):
        rows.append(make_manifest_row(run, "supplement.py", supplement_sha, artifact, stype, res))


    end_utc = _utc_now()
    for row in rows:
        row["start_utc"] = start_utc
        row["end_utc"] = end_utc

    # 上一次的 manifest.csv 不覆盖：先改名留着，再新建这次的结果
    manifest = case_dir / "manifest.csv"
    if manifest.exists():
        n = 1
        while (case_dir / f"manifest_prev_{n}.csv").exists():
            n += 1
        manifest.rename(case_dir / f"manifest_prev_{n}.csv")

    buf = io.StringIO(newline="")
    writer = csv.DictWriter(buf, fieldnames=MANIFEST_COLUMNS)
    writer.writeheader()
    writer.writerows(rows)
    safe_write(case_dir, "manifest.csv", buf.getvalue().encode("utf-8-sig"))

    # 收尾打印：一共多少条、每种状态各多少条
    stats = Counter(row["status"] for row in rows)
    print(f"采集完成：共 {len(rows)} 条记录，时间 {start_utc} ~ {end_utc}")
    print("状态统计：" + "  ".join(f"{k}={v}" for k, v in stats.most_common()))
    print(f"清单文件：{case_dir / 'manifest.csv'}")
    return 0
