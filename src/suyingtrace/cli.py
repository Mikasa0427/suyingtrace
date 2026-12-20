r"""命令行入口。

用法:
    python -m suyingtrace rules validate -C rules\win_p0
    python -m suyingtrace collect -C rules\win_p0 --case cases\s_probe
    python -m suyingtrace sigtest C:\Windows\System32\notepad.exe
    python -m suyingtrace timeline --case cases\s1
    python -m suyingtrace analyze --case cases\s1
    python -m suyingtrace report --case cases\s1
    python -m suyingtrace run --rules rules\win_p0\AutoRun.yaml --case cases\s1
"""

import argparse
import sys
import unicodedata
from pathlib import Path



def _width(text):
    # 中文按 2 列算，用来对齐表格
    n = 0
    for ch in text:
        n += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return n


def _pad(text, width):
    # 右侧补空格到指定显示宽度
    return text + " " * max(0, width - _width(text))


def print_table(headers, rows):
    # 按显示宽度对齐，打印一个纯文本表格
    widths = [_width(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], _width(cell))

    print("  ".join(_pad(h, widths[i]) for i, h in enumerate(headers)))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print("  ".join(_pad(cell, widths[i]) for i, cell in enumerate(row)))


def _cmd_rules_validate(args):
    from .rules import validate_folder

    # 目录不存在就不用往下跑了，退出码 2
    folder = Path(args.rules_dir)
    if not folder.is_dir():
        print(f"[错误] 规则目录不存在：{folder}")
        return 2

    rows, problems, file_count = validate_folder(folder)

    print("=== 溯影 SuyingTrace 规则最小校验 ===")
    print(f"规则目录：{folder.resolve()}")
    print(
        f"文件数：{file_count}    artifact 数：{len(rows)}    "
        f"source 总数：{sum(r['sources'] for r in rows)}"
    )
    print()

    # 1) 统计表：文件 / artifact 名 / source 数 / 各类型数量 / 是否属于支持范围
    print("【一、统计表】")
    headers = ["文件", "artifact 名", "source 数", "各类型数量", "是否属于支持范围"]
    table = [
        [r["file"], r["artifact"], str(r["sources"]), r["types"], r["scope"]]
        for r in rows
    ]
    print_table(headers, table)
    print(
        "注：支持范围 = 采集器支持的 5 类数据源"
        "（FILE、PATH、REGISTRY_KEY、REGISTRY_VALUE、COMMAND）；WMI 不支持。"
    )
    print()

    # 2) 问题清单：格式为 [文件] 级别 描述
    print("【二、问题清单】")
    if problems:
        for fname, level, msg in problems:
            print(f"[{fname}] {level} {msg}")
        errs = sum(1 for p in problems if p[1] == "错误")
        print(f"共 {len(problems)} 条问题（错误 {errs} 条，警告 {len(problems) - errs} 条）")
    else:
        print("（无）共 0 条问题")

    # 有「错误」时退出码 1；只有警告或没问题时 0
    return 1 if any(p[1] == "错误" for p in problems) else 0


def _cmd_collect(args):
    from .collect import run_collect

    # 真正干活的在 collect.py 里，这里只把两个参数传过去
    return run_collect(args.rules_path, args.case)


def _cmd_sigtest(args):
    from .signature import sigtest_cli

    # 真正做签名校验的是 signature.py，这里只把路径转过去
    return sigtest_cli([args.path])


def _cmd_timeline(args):
    from .timeline import run_timeline

    # 把 AutoRun 采集结果转成 timeline.csv
    return run_timeline(args.case)


def _cmd_evtxstat(args):
    from .evtx import run_evtxstat

    # 统计 Security / System 中 4 个事件 ID 的条数
    return run_evtxstat(args.case)


def _cmd_analyze(args):
    from .analyze import run_analyze

    # 按 R1 最小规则生成 findings.csv / leads.csv
    return run_analyze(args.case)


def _cmd_report(args):
    from .report import run_report

    # 生成单文件 HTML 报告（默认 report\case-<case>.html，可用 --out 指定）
    return run_report(args.case, args.out)


def _cmd_run(args):
    from .analyze import run_analyze
    from .collect import run_collect
    from .report import run_report
    from .timeline import run_timeline

    # 一条命令按顺序跑完整条链：collect -> timeline -> analyze -> report
    print("=== [1/4] collect ===")
    rc = run_collect(args.rules_path, args.case)
    if rc not in (0, None):
        return rc

    print("=== [2/4] timeline ===")
    rc = run_timeline(args.case)
    if rc not in (0, None):
        return rc

    print("=== [3/4] analyze ===")
    rc = run_analyze(args.case)
    if rc not in (0, None):
        return rc

    print("=== [4/4] report ===")
    # run 链沿用旧位置 cases\<case>\report.html，report 子命令默认写到 report\ 下
    rc = run_report(args.case, str(Path(args.case) / "report.html"))
    if rc not in (0, None):
        return rc

    print("=== 全流程完成 ===")
    return 0

def _cmd_selftest(args):
    from .policy import selftest as run_policy_selftest

    # 白名单策略自测：5 条用例必须全部 PASS
    return run_policy_selftest()


def build_parser():
    # 子命令结构：rules validate / collect / sigtest / timeline / analyze / report / run
    parser = argparse.ArgumentParser(
        prog="suyingtrace",
        description="溯影 SuyingTrace：规则校验与采集",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # evtxstat：统计 Security/System 中 4624/4625/4720/7045
    ev = sub.add_parser("evtxstat", help="统计 Security/System 中 4 个事件 ID 的数量")
    ev.add_argument("--case", dest="case", required=True, help="case 目录，如 cases\\probe")
    ev.set_defaults(handler=_cmd_evtxstat)

    rules_p = sub.add_parser("rules", help="规则相关操作")
    rules_sub = rules_p.add_subparsers(dest="rules_command", required=True)


    p = rules_sub.add_parser("validate", help="最小校验规则文件并输出统计表")
    p.add_argument(
        "-C",
        "--rules-dir",
        dest="rules_dir",
        required=True,
        help="规则目录，如 rules\\win_p0",
    )
    p.set_defaults(handler=_cmd_rules_validate)

    # collect：-C 可以给规则目录，也可以给单个 yaml 文件
    c = sub.add_parser("collect", help="按规则把证据采集到 case 目录")
    c.add_argument(
        "-C",
        "--rules",
        dest="rules_path",
        required=True,
        help="规则目录或单个 yaml，如 rules\\win_p0 或 rules\\win_p0\\AutoRun.yaml",
    )
    c.add_argument(
        "--case",
        dest="case",
        required=True,
        help="case 目录，如 cases\\s_probe",
    )
    c.set_defaults(handler=_cmd_collect)

    # sigtest：测试单个 PE 文件的签名状态
    s = sub.add_parser("sigtest", help="测试 PE 文件的签名状态")
    s.add_argument("path", help="要测试的文件路径")
    s.set_defaults(handler=_cmd_sigtest)

    # timeline：把 AutoRun 采集结果转成最小时间线
    t = sub.add_parser("timeline", help="把 AutoRun 采集结果转成 timeline.csv")
    t.add_argument("--case", dest="case", required=True, help="case 目录，如 cases\\s1")
    t.set_defaults(handler=_cmd_timeline)

    # analyze：R1 最小研判
    a = sub.add_parser("analyze", help="按 R1 最小规则生成 findings.csv / leads.csv")
    a.add_argument("--case", dest="case", required=True, help="case 目录，如 cases\\s1")
    a.set_defaults(handler=_cmd_analyze)

    # report：生成单文件 HTML 报告
    r = sub.add_parser("report", help="生成单文件 HTML 报告（默认 report\\case-<case>.html）")
    r.add_argument("--case", dest="case", required=True, help="case 目录，如 cases\\s1")
    r.add_argument("--out", dest="out", default=None, help="输出路径，如 report\\case-s1.html")
    r.set_defaults(handler=_cmd_report)

    # run：一条命令顺序执行 collect -> timeline -> analyze -> report
    run_p = sub.add_parser("run", help="依次执行 collect -> timeline -> analyze -> report")
    run_p.add_argument(
        "-C",
        "--rules",
        dest="rules_path",
        required=True,
        help="规则文件，如 rules\\win_p0\\AutoRun.yaml",
    )
    run_p.add_argument(
        "--case",
        dest="case",
        required=True,
        help="case 目录，如 cases\\s1",
    )
    run_p.set_defaults(handler=_cmd_run)

    # selftest：白名单策略自测
    st = sub.add_parser("selftest", help="白名单策略自测（5 条用例）")
    st.set_defaults(handler=_cmd_selftest)


    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
