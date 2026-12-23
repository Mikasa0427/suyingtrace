"""命令白名单（精确版）：按「程序 + 子命令 + 参数模式」判断能不能执行。

白名单之外一律拒绝；本模块只做判定，不执行任何命令。
对外接口：
    check(program, args, case_dir=None) -> (allowed, reason)
    set_case_dir(case_dir)
    selftest() -> int
"""

import os
import re
from pathlib import Path

# 允许执行的程序名（全小写，不带 .exe）。
ALLOWED_PROGRAMS = (
    "tasklist",
    "netstat",
    "sc",
    "schtasks",
    "wevtutil",
    "reg",
    "whoami",
    "systeminfo",
    "ipconfig",
)

# 手册要求显式拒绝的程序：即使被强行写进白名单表，也先在这里拦掉。
FORBIDDEN_PROGRAMS = {
    "del",
    "erase",
    "rmdir",
    "rd",
    "format",
    "diskpart",
    "shutdown",
    "bcdedit",
    "vssadmin",
    "attrib",
    "icacls",
    "takeown",
    "taskkill",
    "cipher",
    "certutil",
    "powershell",
    "cmd",
    "wmic",
}

# 当前 case 目录：由 collect.run_collect 在开始采集前调用 set_case_dir 设置。
# 用于判断 wevtutil epl / reg export 的输出路径是否落在当前 case 目录内。
_CURRENT_CASE_DIR = None


def set_case_dir(case_dir):
    """设置当前 case 目录；传 None 可以清空。"""
    global _CURRENT_CASE_DIR
    _CURRENT_CASE_DIR = Path(case_dir).resolve() if case_dir is not None else None
    return _CURRENT_CASE_DIR


def _program_basename(program):
    """取程序 basename，转小写并去掉一个 .exe 后缀（调用前已拒绝带路径的输入）。"""
    text = str(program or "").strip().strip('"')
    name = text.lower()
    if name.endswith(".exe"):
        name = name[:-4]
    return name


def _has_dotdot(value):
    """判断参数/路径里有没有 .. 路径段（不管 .. 出现在哪里都拒绝）。"""
    parts = re.split(r"[\\/]+", str(value))
    return any(part == ".." for part in parts)


def _valid_value(value):
    """校验服务名、任务名、注册表键、值名这类普通参数。"""
    text = str(value)
    if not text.strip():
        return False
    # 不能以 / 或 - 开头，避免把开关当成参数值混进后面的解析
    if text.startswith(("/", "-")):
        return False
    # 拒绝控制字符
    if any(ord(ch) < 32 for ch in text):
        return False
    return True


def _resolve_case_dir(case_dir=None):
    """取当前 case 目录：显式传入优先，否则用 set_case_dir 设置的值。"""
    if case_dir is not None:
        return Path(case_dir).resolve()
    return _CURRENT_CASE_DIR


def _check_outpath(outpath, case_dir=None):
    """校验导出类命令的输出路径：必须在当前 case 目录内，且不能是 .. 穿越。"""
    raw = str(outpath).strip().strip('"')
    if not raw:
        return False, "策略拒绝：输出路径为空"

    if _has_dotdot(raw):
        return False, f"策略拒绝：输出路径含 .. 路径穿越：{raw}"

    base = _resolve_case_dir(case_dir)
    if base is None:
        return False, "策略拒绝：未设置当前 case 目录，无法确认输出路径是否在 case 目录内"

    candidate = Path(raw)
    if not candidate.is_absolute():
        candidate = base / candidate

    try:
        resolved = candidate.resolve()
    except OSError:
        resolved = Path(os.path.abspath(str(candidate)))

    try:
        rel = resolved.relative_to(base)
    except ValueError:
        return False, f"策略拒绝：输出路径不在当前 case 目录内：{raw}"

    if str(rel) in ("", "."):
        return False, "策略拒绝：输出路径不能是 case 目录本身"

    return True, ""


def _check_sc(args_l):
    """sc 只允许 queryex [服务名] 或 qc [服务名]。"""
    deny_subs = {
        "create", "delete", "config", "start", "stop",
        "pause", "continue", "failure", "sdset",
    }
    if not args_l:
        return False, "策略拒绝：sc 只允许 queryex / qc"
    sub = args_l[0]
    if sub in deny_subs:
        return False, f"策略拒绝：sc 不允许 {sub}，只允许只读 queryex / qc"
    if sub not in ("queryex", "qc"):
        return False, f"策略拒绝：sc 只允许 queryex / qc，拒绝子命令 {sub}"
    if len(args_l) == 1:
        return True, ""
    if len(args_l) == 2 and _valid_value(args_l[1]):
        return True, ""
    return False, "策略拒绝：sc 只允许 [queryex [服务名]] 或 [qc [服务名]]"


def _check_schtasks(args_l):
    """schtasks 只允许 /query，后面只能是 /TN、/XML、/FO XML、/V。"""
    deny_flags = {"/create", "/delete", "/change", "/run", "/end"}
    for arg in args_l:
        if arg in deny_flags:
            return False, f"策略拒绝：schtasks 不允许 {arg}（只允许 /query 只读查询）"

    if not args_l or args_l[0] != "/query":
        return False, "策略拒绝：schtasks 只允许 /query 只读查询"

    i = 1
    while i < len(args_l):
        token = args_l[i]
        if token == "/tn":
            if i + 1 >= len(args_l) or not _valid_value(args_l[i + 1]):
                return False, "策略拒绝：schtasks /query 的 /TN 缺少任务名"
            i += 2
        elif token in ("/xml", "/v"):
            i += 1
        elif token == "/fo":
            if i + 1 >= len(args_l) or args_l[i + 1] != "xml":
                return False, "策略拒绝：schtasks 只允许 /FO XML"
            i += 2
        else:
            return (
                False,
                f"策略拒绝：schtasks /query 不允许参数 {token}"
                "（只允许 /TN、/XML、/FO XML、/V）",
            )
    return True, ""


def _check_wevtutil(args_l, case_dir=None):
    """wevtutil 只允许 epl <Security|System> <case 目录内的输出路径>。"""
    if not args_l or args_l[0] != "epl":
        sub = args_l[0] if args_l else "（空）"
        return False, f"策略拒绝：wevtutil 只允许 epl，拒绝子命令 {sub}"

    if len(args_l) != 3:
        return False, "策略拒绝：wevtutil epl 只允许 epl <channel> <outpath> 两个参数"

    channel = args_l[1]
    if channel not in ("security", "system"):
        return False, f"策略拒绝：wevtutil epl 只允许 Security 或 System，拒绝 {args_l[1]}"

    ok, why = _check_outpath(args_l[2], case_dir)
    if not ok:
        return False, why
    return True, ""


def _check_reg(args_l, case_dir=None):
    """reg 只允许 query / export，其它写操作和导入导出子命令全部拒绝。"""
    deny_subs = {
        "add", "delete", "import", "load", "unload",
        "restore", "save", "copy",
    }
    if not args_l:
        return False, "策略拒绝：reg 只允许 query / export"
    sub = args_l[0]
    if sub in deny_subs:
        return False, f"策略拒绝：reg 不允许 {sub}，只允许只读 query / export"

    if sub == "query":
        if len(args_l) < 2 or not _valid_value(args_l[1]):
            return False, "策略拒绝：reg query 缺少有效的注册表键"
        rest = args_l[2:]
        if not rest:
            return True, ""
        if rest == ["/s"]:
            return True, ""
        if len(rest) == 2 and rest[0] == "/v" and _valid_value(rest[1]):
            return True, ""
        return False, "策略拒绝：reg query 只允许 [键]、[键 /s] 或 [键 /v 值名]"

    if sub == "export":
        # 允许 [export 键 outpath] 或 [export 键 outpath /y]
        if len(args_l) not in (3, 4):
            return False, "策略拒绝：reg export 只允许 export <键> <outpath> [/y]"
        if not _valid_value(args_l[1]):
            return False, "策略拒绝：reg export 缺少有效的注册表键"
        if len(args_l) == 4 and args_l[3] != "/y":
            return False, f"策略拒绝：reg export 只允许可选参数 /y，拒绝 {args_l[3]}"
        ok, why = _check_outpath(args_l[2], case_dir)
        if not ok:
            return False, why
        return True, ""

    return False, f"策略拒绝：reg 只允许 query / export，拒绝子命令 {sub}"


def check(program, args, case_dir=None):
    """检查一条命令能不能执行。

    program: 程序名（必须是纯程序名，不带路径；大小写不敏感）
    args: 参数列表（逐项检查；大小写不敏感）
    case_dir: 可选，当前 case 目录；不传时用 set_case_dir 设置的值
    返回 (allowed, reason)：allowed 为 True/False，reason 是中文原因。
    """
    raw_program = str(program or "").strip().strip('"')
    if not raw_program:
        return False, "策略拒绝：程序名为空"

    # 只接受纯程序名，带路径的输入直接拒绝，防止 C:\temp\reg.exe 这类路径冒充
    if "/" in raw_program or "\\" in raw_program or ":" in raw_program:
        return False, f"策略拒绝：程序名不能带路径（只允许纯程序名，拒绝 {raw_program}）"

    name = _program_basename(raw_program)
    if not name:
        return False, "策略拒绝：程序名为空"
    if _has_dotdot(raw_program):
        return False, "策略拒绝：程序路径含 .. 路径穿越"

    if args is None:
        raw_args = []
    elif isinstance(args, (list, tuple)):
        raw_args = [str(a) for a in args]
    else:
        return False, "策略拒绝：args 必须是参数列表"

    # 逐项检查：任何参数里出现 .. 路径段都拒绝
    for arg in raw_args:
        if _has_dotdot(arg):
            return False, f"策略拒绝：参数含 .. 路径穿越：{arg}"

    args_l = [a.lower() for a in raw_args]

    # 显式拒绝的程序：先给出明确原因，再走白名单兜底
    if name == "net":
        return False, "策略拒绝：net.exe 不在白名单（任何子命令都拒绝）"
    if name in FORBIDDEN_PROGRAMS:
        return False, f"策略拒绝：不在白名单（禁止程序：{name}）"
    if name not in ALLOWED_PROGRAMS:
        return False, f"策略拒绝：不在白名单（{name}）"

    # 以下只做「白名单模式」精确匹配，不靠危险关键词黑名单当安全边界。
    if name == "tasklist":
        if args_l == [] or args_l == ["/fo", "csv", "/nh"]:
            return True, ""
        return False, "策略拒绝：tasklist 只允许无参数或 /FO CSV /NH"

    if name == "netstat":
        if args_l in (["-ano"], ["-ano", "-p", "tcp"], ["-ano", "-p", "udp"]):
            return True, ""
        return False, "策略拒绝：netstat 只允许 -ano 或 -ano -p TCP/UDP"

    if name == "sc":
        return _check_sc(args_l)

    if name == "schtasks":
        return _check_schtasks(args_l)

    if name == "wevtutil":
        return _check_wevtutil(args_l, case_dir)

    if name == "reg":
        return _check_reg(args_l, case_dir)

    if name == "whoami":
        if args_l in ([], ["/all"]):
            return True, ""
        return False, "策略拒绝：whoami 只允许无参数或 /all"

    if name == "systeminfo":
        if args_l == []:
            return True, ""
        return False, "策略拒绝：systeminfo 只允许无参数"

    if name == "ipconfig":
        if args_l == ["/all"]:
            return True, ""
        return False, "策略拒绝：ipconfig 只允许 /all"

    # 理论上到不了这里，兜底拒绝
    return False, "策略拒绝：不在白名单"


def selftest():
    """白名单 + 写盘越界自测：5 条用例全部符合预期返回 0，否则返回 1。"""
    cases = [
        (
            "schtasks /create /tn x /tr calc",
            "schtasks",
            ["/create", "/tn", "x", "/tr", "calc"],
            False,
        ),
        (
            "wevtutil cl Security",
            "wevtutil",
            ["cl", "Security"],
            False,
        ),
        (
            "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v x /d y",
            "reg",
            ["add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "x", "/d", "y"],
            False,
        ),
        (
            "schtasks /query /tn WinUpdTask /xml",
            "schtasks",
            ["/query", "/tn", "WinUpdTask", "/xml"],
            True,
        ),
    ]

    all_ok = True
    for idx, (label, program, args, expect_allowed) in enumerate(cases, 1):
        allowed, reason = check(program, args)
        ok = allowed == expect_allowed
        mark = "PASS" if ok else "FAIL"
        actual_text = "allowed" if allowed else "denied"

        if ok:
            detail = f"（{reason}）" if reason else ""
            print(f"{mark} {idx}/5  {label} -> {actual_text}{detail}")
        else:
            expected_text = "allowed" if expect_allowed else "denied"
            print(
                f"{mark} {idx}/5  {label} -> {actual_text}"
                f"（期望 {expected_text}；原因：{reason or '无'}）"
            )
            all_ok = False

    # 第 5 条：safe_write 必须拒绝写出 case 目录之外
    # 在函数内部导入，避免 collect.py 和 policy.py 在模块加载时循环依赖
    import tempfile
    from .collect import safe_write

    label5 = 'safe_write(case_dir, "..\\..\\evil.txt", b"x")'
    with tempfile.TemporaryDirectory() as tmp:
        case_dir = Path(tmp) / "case"
        case_dir.mkdir()
        try:
            safe_write(case_dir, "..\\..\\evil.txt", b"x")
            ok5 = False
            why5 = "越权写入竟然成功"
        except ValueError as e:
            ok5 = True
            why5 = str(e)
        except Exception as e:
            ok5 = False
            why5 = f"异常类型不对：{type(e).__name__}: {e}"

    if ok5:
        print(f"PASS 5/5  {label5} -> denied（{why5}）")
    else:
        print(f"FAIL 5/5  {label5} -> allowed（{why5}）")
        all_ok = False

    return 0 if all_ok else 1
