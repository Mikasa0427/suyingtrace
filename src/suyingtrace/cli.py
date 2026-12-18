# -*- coding: utf-8 -*-
"""命令行入口（骨架）。

这一版只保证 python -m suyingtrace 能跑起来、能看版本号，
子命令等规则模块落地后再接。
"""

import argparse
import sys

__version__ = "0.1.0"


def build_parser():
    parser = argparse.ArgumentParser(
        prog="suyingtrace",
        description="溯影 SuyingTrace：Windows 主机自启动取证",
    )
    parser.add_argument("--version", action="version", version=f"suyingtrace {__version__}")
    return parser


def main(argv=None):
    build_parser().parse_args(argv)
    print("骨架阶段：子命令还没接上。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
