# -*- coding: utf-8 -*-
"""
溯影 SuyingTrace 签名校验模块

默认且唯一实现：ctypes 调用 WinVerifyTrust 验证 PE 文件的嵌入签名。
不调用 sigcheck、PowerShell 或任何外部 exe。

status 四类：
  valid   : 有有效嵌入签名
  unsigned: 无嵌入签名，且系统 catalog 中也未找到
  invalid : WinVerifyTrust 明确返回签名无效类错误
  unknown : 路径不存在、非 PE、API 失败、其他返回码、或仅 catalog 签名

已知局限（写进 README）：
  - catalog 只做存在性探测，不验证 catalog 自身签名，因此归为 unknown
  - 不查询过期证书的在线状态；已设置 WTD_REVOKE_NONE + cache-only
  - unknown 不等于无签名，不作为 R1/R5 的触发条件
"""

from __future__ import annotations

import ctypes
import os
import sys
import time
from ctypes import wintypes

# ---------------------------------------------------------------------------
# WinVerifyTrust 常量
# ---------------------------------------------------------------------------
STATUS_SUCCESS = 0x00000000

# 无嵌入签名 / 找不到签名形式 / 找不到提供者：需要先做 catalog 探测
TRUST_E_NOSIGNATURE = 0x800B0100
TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003
TRUST_E_PROVIDER_UNKNOWN = 0x800B0001

# 明确属于“签名无效”的返回码
TRUST_E_BAD_DIGEST = 0x80096010
CERT_E_UNTRUSTEDROOT = 0x800B0109
CERT_E_EXPIRED = 0x800B0101
CERT_E_CHAINING = 0x800B010A
TRUST_E_EXPLICIT_DISTRUST = 0x800B0111
CERT_E_REVOKED = 0x800B010C
CERT_E_REVOCATION_FAILURE = 0x800B010E

_UNSIGNED_CODES = {
    TRUST_E_NOSIGNATURE: "TRUST_E_NOSIGNATURE",
    TRUST_E_SUBJECT_FORM_UNKNOWN: "TRUST_E_SUBJECT_FORM_UNKNOWN",
    TRUST_E_PROVIDER_UNKNOWN: "TRUST_E_PROVIDER_UNKNOWN",
}

_INVALID_CODES = {
    TRUST_E_BAD_DIGEST: "TRUST_E_BAD_DIGEST",
    CERT_E_UNTRUSTEDROOT: "CERT_E_UNTRUSTEDROOT",
    CERT_E_EXPIRED: "CERT_E_EXPIRED",
    CERT_E_CHAINING: "CERT_E_CHAINING",
    TRUST_E_EXPLICIT_DISTRUST: "TRUST_E_EXPLICIT_DISTRUST",
    CERT_E_REVOKED: "CERT_E_REVOKED",
    CERT_E_REVOCATION_FAILURE: "CERT_E_REVOCATION_FAILURE",
}

# WINTRUST_DATA 选项
WTD_UI_NONE = 2
WTD_REVOKE_NONE = 0
WTD_CHOICE_FILE = 1
WTD_STATEACTION_VERIFY = 1
WTD_STATEACTION_CLOSE = 2
WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000

# 辅助常量
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
OPEN_EXISTING = 3
FILE_ATTRIBUTE_NORMAL = 0x00000080


# ---------------------------------------------------------------------------
# 基础结构体
# ---------------------------------------------------------------------------
class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]


# WINTRUST_ACTION_GENERIC_VERIFY_V2 = {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
_GUID_VERIFY_V2 = GUID()
_GUID_VERIFY_V2.Data1 = 0x00AAC56B
_GUID_VERIFY_V2.Data2 = 0xCD44
_GUID_VERIFY_V2.Data3 = 0x11D0
for _i, _b in enumerate((0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE)):
    _GUID_VERIFY_V2.Data4[_i] = _b


class WINTRUST_FILE_INFO(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),       # 本结构体的大小
        ("pcwszFilePath", wintypes.LPCWSTR), # 待验证文件路径
        ("hFile", wintypes.HANDLE),          # 可为 NULL；此处传 NULL，由系统打开路径
        ("pgKnownSubject", wintypes.LPVOID), # 可为 NULL；此处传 NULL
    ]


class WINTRUST_DATA(ctypes.Structure):
    _fields_ = [
        ("cbStruct", wintypes.DWORD),              # 本结构体大小
        ("pPolicyCallbackData", wintypes.LPVOID),  # NULL
        ("pSIPClientData", wintypes.LPVOID),       # NULL
        ("dwUIChoice", wintypes.DWORD),            # WTD_UI_NONE
        ("fdwRevocationChecks", wintypes.DWORD),   # WTD_REVOKE_NONE
        ("dwUnionChoice", wintypes.DWORD),         # WTD_CHOICE_FILE
        ("pFile", wintypes.LPVOID),                # 指向 WINTRUST_FILE_INFO
        ("dwStateAction", wintypes.DWORD),         # VERIFY / CLOSE
        ("hWVTStateData", wintypes.HANDLE),        # 系统填写的状态句柄
        ("pwszURLReference", wintypes.LPWSTR),     # NULL
        ("dwProvFlags", wintypes.DWORD),           # WTD_CACHE_ONLY_URL_RETRIEVAL
        ("dwUIContext", wintypes.DWORD),           # 0
        ("pSignatureSettings", wintypes.LPVOID),   # NULL
    ]


def _flags_used() -> dict:
    """返回本次校验实际使用的离线参数，便于审计和截图。"""
    return {
        "dwUIChoice": "WTD_UI_NONE (2)",
        "fdwRevocationChecks": "WTD_REVOKE_NONE (0)",
        "dwUnionChoice": "WTD_CHOICE_FILE (1)",
        "dwProvFlags": "WTD_CACHE_ONLY_URL_RETRIEVAL (0x1000)",
        "dwProvFlagsValue": WTD_CACHE_ONLY_URL_RETRIEVAL,
        "dwStateAction": "WTD_STATEACTION_VERIFY (1) + WTD_STATEACTION_CLOSE (2)",
        "catalogProbe": (
            "CryptCATAdminAcquireContext2 / "
            "CryptCATAdminCalcHashFromFileHandle2 / "
            "CryptCATAdminEnumCatalogFromHash"
        ),
    }


# ---------------------------------------------------------------------------
# PE 检查与 WinVerifyTrust
# ---------------------------------------------------------------------------
def _is_pe_file(path: str) -> bool:
    """只接受 MZ + PE\\0\\0 的 PE 文件；txt/docx 等直接判 unknown。"""
    try:
        if not os.path.isfile(path):
            return False
        with open(path, "rb") as f:
            if f.read(2) != b"MZ":
                return False
            f.seek(0x3C)
            raw = f.read(4)
            if len(raw) != 4:
                return False
            pe_offset = int.from_bytes(raw, "little")
            if pe_offset <= 0:
                return False
            f.seek(pe_offset)
            return f.read(4) == b"PE\x00\x00"
    except OSError:
        return False


def _winverifytrust(path: str) -> tuple[int | None, str | None]:
    """调用 WinVerifyTrust，返回 (32 位返回码, 错误信息)。"""
    try:
        wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
        wintrust.WinVerifyTrust.argtypes = [
            wintypes.HWND,
            ctypes.POINTER(GUID),
            wintypes.LPVOID,
        ]
        wintrust.WinVerifyTrust.restype = wintypes.LONG
    except OSError as exc:
        return None, f"无法加载 wintrust.dll: {exc}"

    file_info = WINTRUST_FILE_INFO()
    file_info.cbStruct = ctypes.sizeof(WINTRUST_FILE_INFO)
    file_info.pcwszFilePath = path
    file_info.hFile = None
    file_info.pgKnownSubject = None

    wd = WINTRUST_DATA()
    wd.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    wd.pPolicyCallbackData = None
    wd.pSIPClientData = None
    wd.dwUIChoice = WTD_UI_NONE
    wd.fdwRevocationChecks = WTD_REVOKE_NONE
    wd.dwUnionChoice = WTD_CHOICE_FILE
    wd.pFile = ctypes.cast(ctypes.pointer(file_info), ctypes.c_void_p)
    wd.dwStateAction = WTD_STATEACTION_VERIFY
    wd.hWVTStateData = None
    wd.pwszURLReference = None
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL
    wd.dwUIContext = 0
    wd.pSignatureSettings = None

    try:
        ret = wintrust.WinVerifyTrust(
            None,
            ctypes.byref(_GUID_VERIFY_V2),
            ctypes.cast(ctypes.pointer(wd), ctypes.c_void_p),
        )
        code = int(ret) & 0xFFFFFFFF
    except OSError as exc:
        return None, f"WinVerifyTrust 调用异常: {exc}"
    finally:
        # 通知系统释放本次校验产生的状态数据
        wd.dwStateAction = WTD_STATEACTION_CLOSE
        try:
            wintrust.WinVerifyTrust(
                None,
                ctypes.byref(_GUID_VERIFY_V2),
                ctypes.cast(ctypes.pointer(wd), ctypes.c_void_p),
            )
        except Exception:
            pass

    return code, None


# ---------------------------------------------------------------------------
# catalog 存在性探测（不验 catalog 自身签名）
# ---------------------------------------------------------------------------
def _catalog_exists(path: str) -> bool:
    """
    使用 CryptCATAdmin* 系列 API 判断系统 catalog 中是否有该文件的哈希。
    只判断存在性，不验证 catalog 自身；任何失败一律返回 False，不抛异常。
    """
    wintrust = None
    kernel32 = None
    h_file = None
    h_cat_admin = wintypes.HANDLE()
    h_catalog = wintypes.HANDLE()

    try:
        wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.LPVOID,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        h_file = kernel32.CreateFileW(
            path,
            GENERIC_READ,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            None,
        )
        invalid_handle = ctypes.c_void_p(-1).value
        if not h_file or h_file == invalid_handle:
            return False

        # 优先 Win8+ 的 AcquireContext2；失败则回退旧接口
        acquired = False
        try:
            fn2 = wintrust.CryptCATAdminAcquireContext2
            fn2.argtypes = [
                ctypes.POINTER(wintypes.HANDLE),
                ctypes.POINTER(GUID),
                wintypes.LPCWSTR,
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            fn2.restype = wintypes.BOOL
            acquired = bool(fn2(ctypes.byref(h_cat_admin), None, None, None, 0))
        except AttributeError:
            acquired = False

        if not acquired:
            h_cat_admin = wintypes.HANDLE()
            try:
                fn1 = wintrust.CryptCATAdminAcquireContext
                fn1.argtypes = [
                    ctypes.POINTER(wintypes.HANDLE),
                    ctypes.POINTER(GUID),
                    wintypes.DWORD,
                ]
                fn1.restype = wintypes.BOOL
                acquired = bool(fn1(ctypes.byref(h_cat_admin), None, 0))
            except AttributeError:
                acquired = False

        if not acquired or not h_cat_admin.value:
            return False

        # 先取哈希长度，再计算哈希
        calc2 = wintrust.CryptCATAdminCalcHashFromFileHandle2
        calc2.argtypes = [
            wintypes.HANDLE,
            wintypes.HANDLE,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
        ]
        calc2.restype = wintypes.BOOL

        cb_hash = wintypes.DWORD(0)
        ok = calc2(h_cat_admin, h_file, ctypes.byref(cb_hash), None, 0)
        if not ok or cb_hash.value == 0:
            return False

        hash_buf = (ctypes.c_ubyte * cb_hash.value)()
        ok = calc2(h_cat_admin, h_file, ctypes.byref(cb_hash), hash_buf, 0)
        if not ok:
            return False

        # 枚举 catalog：
        # 第 5 个参数 phPrevCatInfo 是“上一次枚举的句柄”，第一次传 NULL；
        # 真正的 catalog 句柄是返回值，不是 phPrevCatInfo。
        enum_fn = wintrust.CryptCATAdminEnumCatalogFromHash
        enum_fn.argtypes = [
            wintypes.HANDLE,
            ctypes.POINTER(ctypes.c_ubyte),
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.HANDLE),
        ]
        enum_fn.restype = wintypes.HANDLE

        h_prev = wintypes.HANDLE()  # 初始为 NULL，表示从第一个 catalog 开始找
        h_catalog = enum_fn(
            h_cat_admin,
            hash_buf,
            cb_hash.value,
            0,
            ctypes.byref(h_prev),
        )
        if not h_catalog:
            return False

        # 释放 catalog 上下文
        try:
            rel_cat = wintrust.CryptCATAdminReleaseCatalogContext
            rel_cat.argtypes = [wintypes.HANDLE, wintypes.HANDLE, wintypes.DWORD]
            rel_cat.restype = wintypes.BOOL
            rel_cat(h_cat_admin, h_catalog, 0)
        except Exception:
            pass

        return True

    except Exception:
        # 任何 API 失败都当作“未命中”，不让 verify 抛异常
        return False

    finally:
        try:
            if wintrust is not None and h_cat_admin.value:
                rel = wintrust.CryptCATAdminReleaseContext
                rel.argtypes = [wintypes.HANDLE, wintypes.DWORD]
                rel.restype = wintypes.BOOL
                rel(h_cat_admin, 0)
        except Exception:
            pass

        try:
            if kernel32 is not None and h_file and h_file != ctypes.c_void_p(-1).value:
                kernel32.CloseHandle(h_file)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 读取签名者显示名（仅用于展示，不参与判定）
# ---------------------------------------------------------------------------
def _get_signer_name(path: str) -> str:
    """
    用 CryptQueryObject 读取嵌入证书，取第一张证书的简单显示名。
    读取失败返回空字符串，不影响 status 判定。
    """
    crypt32 = None
    h_store = wintypes.HANDLE()
    h_msg = wintypes.HANDLE()

    try:
        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)

        crypt32.CryptQueryObject.argtypes = [
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.DWORD),
            ctypes.POINTER(wintypes.HANDLE),
            ctypes.POINTER(wintypes.HANDLE),
            ctypes.c_void_p,
        ]
        crypt32.CryptQueryObject.restype = wintypes.BOOL

        crypt32.CryptMsgClose.argtypes = [wintypes.HANDLE]
        crypt32.CryptMsgClose.restype = wintypes.BOOL
        crypt32.CertCloseStore.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        crypt32.CertCloseStore.restype = wintypes.BOOL

        encoding = wintypes.DWORD()
        content_type = wintypes.DWORD()
        format_type = wintypes.DWORD()

        # CERT_QUERY_OBJECT_FILE=1
        # CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED = 1 << 10 = 0x400
        # CERT_QUERY_FORMAT_FLAG_BINARY = 2
        ok = crypt32.CryptQueryObject(
            1,
            path,
            0x400,
            2,
            0,
            ctypes.byref(encoding),
            ctypes.byref(content_type),
            ctypes.byref(format_type),
            ctypes.byref(h_store),
            ctypes.byref(h_msg),
            None,
        )
        if not ok or not h_store.value:
            return ""

        crypt32.CertEnumCertificatesInStore.argtypes = [
            wintypes.HANDLE,
            ctypes.c_void_p,
        ]
        crypt32.CertEnumCertificatesInStore.restype = ctypes.c_void_p

        crypt32.CertGetNameStringW.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.c_void_p,
            ctypes.c_void_p,
            wintypes.DWORD,
        ]
        crypt32.CertGetNameStringW.restype = wintypes.DWORD

        cert = crypt32.CertEnumCertificatesInStore(h_store, None)
        if not cert:
            return ""

        cert_ptr = ctypes.c_void_p(cert)
        # CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
        size = crypt32.CertGetNameStringW(cert_ptr, 4, 0, None, None, 0)
        if size <= 1:
            return ""

        buf = ctypes.create_unicode_buffer(size)
        n = crypt32.CertGetNameStringW(
            cert_ptr,
            4,
            0,
            None,
            ctypes.cast(buf, ctypes.c_void_p),
            size,
        )
        return buf.value if n > 0 else ""

    except Exception:
        return ""
    finally:
        try:
            if crypt32 is not None and h_msg.value:
                crypt32.CryptMsgClose(h_msg)
        except Exception:
            pass
        try:
            if crypt32 is not None and h_store.value:
                crypt32.CertCloseStore(h_store, 0)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# 对外接口
# ---------------------------------------------------------------------------
def verify(path: str) -> dict:
    """
    校验一个文件的签名状态。

    返回：
      {
        "status": "valid" | "unsigned" | "invalid" | "unknown",
        "signer": str,
        "detail": str,
        "flags_used": dict,
      }
    """
    flags = _flags_used()

    try:
        raw_path = os.fspath(path)
    except TypeError:
        return {
            "status": "unknown",
            "signer": "",
            "detail": "路径参数无效",
            "flags_used": flags,
        }

    # 展开 %VAR% 和 ~，转绝对路径，避免相对路径误差
    full_path = os.path.abspath(os.path.expandvars(os.path.expanduser(raw_path)))

    if not os.path.isfile(full_path):
        return {
            "status": "unknown",
            "signer": "",
            "detail": "路径不存在或不是文件",
            "flags_used": flags,
        }

    if not _is_pe_file(full_path):
        return {
            "status": "unknown",
            "signer": "",
            "detail": "非 PE 文件，跳过 WinVerifyTrust",
            "flags_used": flags,
        }

    code, error = _winverifytrust(full_path)
    if error is not None or code is None:
        return {
            "status": "unknown",
            "signer": "",
            "detail": error or "WinVerifyTrust 未返回结果",
            "flags_used": flags,
        }

    if code == STATUS_SUCCESS:
        return {
            "status": "valid",
            "signer": _get_signer_name(full_path),
            "detail": "WinVerifyTrust: STATUS_SUCCESS (embedded signature valid)",
            "flags_used": flags,
        }

    if code in _UNSIGNED_CODES:
        if _catalog_exists(full_path):
            return {
                "status": "unknown",
                "signer": "",
                "detail": "catalog-signed; catalog 验证未实现",
                "flags_used": flags,
            }
        return {
            "status": "unsigned",
            "signer": "",
            "detail": (
                f"WinVerifyTrust: 0x{code:08X} "
                f"({_UNSIGNED_CODES[code]}); 无嵌入签名，catalog 未命中"
            ),
            "flags_used": flags,
        }

    if code in _INVALID_CODES:
        return {
            "status": "invalid",
            "signer": _get_signer_name(full_path),
            "detail": f"WinVerifyTrust: 0x{code:08X} ({_INVALID_CODES[code]})",
            "flags_used": flags,
        }

    return {
        "status": "unknown",
        "signer": "",
        "detail": f"WinVerifyTrust: 0x{code:08X}（未映射返回码）",
        "flags_used": flags,
    }


def sigtest_cli(argv: list[str] | None = None) -> int:
    """
    命令行入口，供 cli.py 调用：
      python -m suyingtrace sigtest <文件路径>
    """
    args = list(sys.argv[1:] if argv is None else argv)

    if len(args) != 1:
        print("用法: python -m suyingtrace sigtest <文件路径>")
        return 2

    started = time.perf_counter()
    result = verify(args[0])
    elapsed_ms = (time.perf_counter() - started) * 1000.0

    print(f"status      : {result['status']}")
    print(f"signer      : {result['signer']}")
    print(f"detail      : {result['detail']}")
    print(f"flags_used  : {result['flags_used']}")
    print(f"elapsed_ms  : {elapsed_ms:.2f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(sigtest_cli())
