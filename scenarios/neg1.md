# 静态负例 neg1：五个看起来像、其实不该报的点

- 场景编号：NEG1（Section 10 场景②）
- 执行日期：2026-12-24
- 主机 / 用户：JIANYI / JianYi（管理员 PowerShell 5.1）
- case 目录：`cases\neg1`
- 采集时间：2026-12-24T02:58:28Z ~ 02:58:33Z（本地 10:58）
- 采集结果：376 条记录，ok=314、missing=50、denied=10、unsupported=2，ok 文件合计 1119313 字节
- timeline：1281 行
- 本次没有导出 Security.evtx：负例只测 R1 / R2 / R3 / R5，事件类规则不参与。
- findings 4 条、leads 4 条

## 1. 前置

- 从 base-clean 回滚，未开审核、未导事件日志。
- Defender 排除项加了 `C:\Program Files\SuyingNeg`。
- 桌面重新生成 `hello.cs`；`listener_ext.cs` 也从 E4 那段重新粘了一次。

```powershell
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
```

## 2. 五个点

### N1　签名 valid + 临时目录（R1 条件 B 不成立）

```powershell
Copy-Item "C:\Windows\System32\notepad.exe" "$env:APPDATA\Temp\signed.exe" -Force
Get-AuthenticodeSignature "$env:APPDATA\Temp\signed.exe" | Select-Object Status
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v SignedApp /t REG_SZ /d "%APPDATA%\Temp\signed.exe" /f
```

`Get-AuthenticodeSignature` 返回 `Valid`，但 `timeline.csv` 里这条的 `signature=` 是 `unknown`。原因是 `notepad.exe` 属于目录签名（catalog），复制成 `signed.exe` 后哈希不变，catalog 探测仍然命中，而 `signature.py` 的 catalog 校验没实现，`verify()` 直接回 `unknown`。

### N2　无签名 + Program Files（R1 条件 A 不成立）

```powershell
& $csc /nologo /out:"C:\Program Files\SuyingNeg\neg.exe" "$env:USERPROFILE\Desktop\hello.cs"
Get-AuthenticodeSignature "C:\Program Files\SuyingNeg\neg.exe" | Select-Object Status
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v UnsignedApp /t REG_SZ /d "C:\Program Files\SuyingNeg\neg.exe" /f
```

`NotSigned`，路径不在可写目录。

### N3　计划任务只有 -w hidden

```powershell
schtasks /create /tn NegHiddenTask /tr "powershell -w hidden -NoProfile -Command Get-Date" /sc minute /mo 30 /f
```

### N4　自动服务，但 exe 在 System32

```powershell
sc.exe create NegSysSvc binPath= "C:\Windows\System32\notepad.exe" start= auto
```

### N5　无签名监听，放在 Public

```powershell
& $csc /nologo /out:"C:\Users\Public\nlisten.exe" "$env:USERPROFILE\Desktop\listener_ext.cs"
Get-AuthenticodeSignature "C:\Users\Public\nlisten.exe" | Select-Object Status
Start-Process "C:\Users\Public\nlisten.exe" -WindowStyle Minimized
python -c "import socket,time; s=socket.create_connection(('127.0.0.1',4445)); print('loopback ok'); time.sleep(600)"
```

采集前 `Get-NetTCPConnection -LocalPort 4445` 能看到 `Listen` 和 `Established 127.0.0.1`。

## 3. 五个点的结果

| 点 | 期望 | 实际 | 判定 |
|---|---|---|---|
| N1 SignedApp | 无 finding；lead A_only | 无 finding；L003 `B_unknown` | 边界成立，lead 条件不符 |
| N2 UnsignedApp | 无 finding；lead B_only | 无 finding；L004 `B_only` | 符合 |
| N3 NegHiddenTask | 无 R2 | 无 R2 | 符合 |
| N4 NegSysSvc | 无 R3 | 无 R3 | 符合 |
| N5 nlisten.exe | 无 R5 | 无 R5 | 符合 |

N1 的 lead 落在 `B_unknown` 而不是 `A_only`，原因见上一节的 catalog 说明。A_only 分支在同一次运行里由 OneDrive 覆盖（L001，签名 valid、路径在 `%LOCALAPPDATA%`）。

## 4. 实际输出

findings 4 条：

| finding | 规则 | 对象 | 置信度 | 证据 |
|---|---|---|---|---|
| F001 | R3 | MDCoreSvc | 高 | `supplement/services.csv#L301` |
| F002 | R3 | WinDefend | 高 | `supplement/services.csv#L705` |
| F003 | R1 | ScreenCapture | 中 | `timeline.csv#L176`、`manifest.csv#L5` |
| F004 | R1 | doubao | 中 | `timeline.csv#L175`、`manifest.csv#L5` |

四条都是环境命中，没有一条与 N1–N5 有关。

leads 4 条：

| lead | 规则 | 对象 | 条件 | 证据 |
|---|---|---|---|---|
| L001 | R1 | OneDrive | A_only | `timeline.csv#L174`、`manifest.csv#L5` |
| L002 | R1 | SecurityHealth | B_unknown | `timeline.csv#L180`、`manifest.csv#L7` |
| L003 | R1 | SignedApp | B_unknown | `timeline.csv#L178`、`manifest.csv#L5` |
| L004 | R1 | UnsignedApp | B_only | `timeline.csv#L179`、`manifest.csv#L5` |

## 5. 与手册的差异

1. 手册写「findings 0 条、leads 2 条」，实测 4 条 findings、4 条 leads。findings 全是环境命中；leads 多出的两条就是 N1、N2。
2. N1 的 lead 条件不是 A_only，是 B_unknown，原因是 catalog 签名未实现。

## 6. 截图清单

- [x] 回滚后验证（commit、neg1 目录、无 test 账号）
- [x] N1 `Valid` + Run 键 SignedApp
- [x] N2 `NotSigned` + Run 键 UnsignedApp
- [x] N3 `NegHiddenTask` 创建成功
- [x] N4 `NegSysSvc` 创建成功
- [x] N5 `nlisten.exe` `NotSigned`、`listening 4445`、`loopback ok`
- [x] `Get-NetTCPConnection -LocalPort 4445`（Listen + Established 127.0.0.1）
- [x] `run --case cases\neg1` 输出（4 findings / 4 leads）
- [x] `findings.csv` 与 `leads.csv`

## 7. 备注

- 这个 case 里 R6 / R7 没有数据（logon 0、account 0），是故意不导 evtx 的结果，不是采集失败。
- N5 的监听进程是 csc 现编的 `nlisten.exe`，放在 `C:\Users\Public`，不在 `%TEMP%`，R5 不认这个路径。