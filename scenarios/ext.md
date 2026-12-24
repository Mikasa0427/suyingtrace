# 扩展正例 ext：六个点换写法再测一遍

- 场景编号：EXT（Section 10 场景①）
- 执行日期：2026-12-24
- 主机 / 用户：JIANYI / JianYi（管理员 PowerShell 5.1）
- 快照：pre-ext（宿主机 VMware，E4 连接建立后拍摄）
- case 目录：`cases\ext`
- 采集时间：2026-12-24T02:39:03Z ~ 02:39:08Z（本地 10:39）
- 采集结果：396 条记录，ok=318、missing=66、denied=10、unsupported=2，ok 文件合计 1125320 字节
- timeline：2364 行
- findings 12 条、leads 2 条

## 1. 前置

- 回滚 base-clean 后，审核策略按 Section 9 的两条 GUID 重设：用户帐户管理成功开、失败关，登录成功和失败都开；全量导出 `scenarios\audit-ext.txt`（4171 字节）。
- `net accounts` 锁定阈值 10，三次失败到不了锁定线，没有改。
- Defender 排除项加了 `C:\Users\Public\Downloads` 和 `C:\ProgramData\SuyingExt`，这两个目录当天新建。
- `hello.cs` 在桌面重新生成，`csc` 编译用 `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`。

```powershell
$csc = "C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
```

## 2. 六个点的植入命令

### E1　R1：Run 键指向 %PUBLIC%\Downloads

```powershell
& $csc /nologo /out:"C:\Users\Public\Downloads\eupd.exe" "$env:USERPROFILE\Desktop\hello.cs"
Get-AuthenticodeSignature "C:\Users\Public\Downloads\eupd.exe" | Select-Object Status
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v ExtUpd /t REG_SZ /d "C:\Users\Public\Downloads\eupd.exe" /f
```

`NotSigned`。

### E2　R2：pwsh + 全拼 -EncodedCommand

```powershell
$b64 = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('Write-Output "hello"'))
schtasks /create /tn ExtEncTask /tr "pwsh -EncodedCommand $b64" /sc minute /mo 10 /f
schtasks /query /tn ExtEncTask /xml | Out-File "$env:TEMP\extenctask.xml" -Encoding utf8
Select-String -Path "$env:TEMP\extenctask.xml" -Pattern "Command|Arguments"
```

XML 里是 `<Command>pwsh</Command>`、`<Arguments>-EncodedCommand ...`。本机没装 PowerShell 7，任务跑不起来，只取任务定义。

### E3　R3：ProgramData 下的自动服务

```powershell
Copy-Item "C:\Users\Public\Downloads\eupd.exe" "C:\ProgramData\SuyingExt\svc_ext.exe" -Force
sc.exe create ExtSvc binPath= "C:\ProgramData\SuyingExt\svc_ext.exe" start= auto
sc.exe qc ExtSvc
reg query "HKLM\SYSTEM\CurrentControlSet\Services\ExtSvc" /v Start
reg query "HKLM\SYSTEM\CurrentControlSet\Services\ExtSvc" /v ImagePath
```

Start=0x2，ImagePath 指 `C:\ProgramData\SuyingExt\svc_ext.exe`。

### E4　R5：非回环 ESTABLISHED

```powershell
& $csc /nologo /out:"$env:TEMP\svc2.exe" "$env:USERPROFILE\Desktop\listener_ext.cs"
Get-AuthenticodeSignature "$env:TEMP\svc2.exe" | Select-Object Status
Start-Process "$env:TEMP\svc2.exe" -WindowStyle Minimized
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -ne '127.0.0.1' -and $_.InterfaceAlias -notmatch 'Loopback' } | Select-Object -First 1).IPAddress
python -c "import socket,time; s=socket.create_connection(('$ip',4445)); print('connected'); time.sleep(900)"
```

监听 4445，客户端连的是 VM 自己的局域网地址 `10.0.0.132`，不是 127.0.0.1。这条连接只用于触发 R5 的「非回环 → 高」分支，不是真实外联。

### E5　R6：New-LocalUser 建 test02

```powershell
$pw = ConvertTo-SecureString "P@ssw0rd!2027" -AsPlainText -Force
New-LocalUser -Name test02 -Password $pw -AccountNeverExpires
Get-LocalUser test02
```

### E6　R7：test02 三次失败一次成功

```powershell
runas /user:test02 cmd    # 输错 3 次
runas /user:test02 cmd    # 输对 1 次
```

失败落在 10:31:31、10:31:36、10:31:39，成功在 10:31:59。控制台里 `runas` 报过 4 次 1326，但日志只有 3 条 4625，以日志为准。

## 3. 六个点的命中

| 点 | finding | 规则 | 置信度 | 证据 |
|---|---|---|---|---|
| E1 | F010 | R1 | 中 | `timeline.csv#L1121`（ExtUpd，`Public\Downloads\eupd.exe`，unsigned）、`manifest.csv#L6` |
| E2 | F007 | R2 | 高 | `supplement/tasks.csv#L3`、`raw/tasks/ExtEncTask#L42` |
| E3 | F004 | R3 | 高 | `supplement/services.csv#L183`（Start=2、ImagePath 在 ProgramData） |
| E4 | F002 | R5 | 高 | `timeline.csv#L1087` 进程行（pid 14028、`%TEMP%\svc2.exe`、unsigned）、`#L2336` 连接行（`10.0.0.132:4445 ↔ 10.0.0.132:51738`，ESTABLISHED） |
| E5 | F009 | R6 | 中 | `timeline.csv#L1098`（4720，EventRecordID 31949）、`#L1106`（4624） |
| E6 | F003 | R7 | 高 | `timeline.csv#L1101`–`L1103`（三次 4625）、`#L1106`（4624，EventRecordID 31961） |

六个点都满足「timeline 至少一条相关行 + findings 至少一条 + evidence_refs 指到具体行」。

## 4. 另外 6 条：环境命中

F001 R7 JianYi（高，12/21 17:22–17:24 连续 5 次失败、17:30 成功）、F005 R3 MDCoreSvc（高）、F006 R3 WinDefend（高）、F008 R6 32304（中，12/21 建号）、F011 R1 ScreenCapture（中）、F012 R1 doubao（中）。

这 6 条与 Section 9 基线的 6 条一一对应，对象、置信度都没变。

## 5. leads

`leads.csv` 2 条：L001 R1 OneDrive（A_only，签名 valid）、L002 R1 SecurityHealth（B_unknown）。

手册预判的是 `ExtSvc / B_only` 与 `ExtEncTask / B_unknown`，实际没出现。原因在 `src\suyingtrace\analyze.py` 第 452–458 行：服务和计划任务行不带显式签名时，只有路径先落在 R1 的可写目录才继续判定，否则直接跳过，避免把每条系统服务都写成 B_unknown。`ExtSvc` 在 `ProgramData`、`ExtEncTask` 的命令是 `pwsh`，都不在可写清单里，所以进不了 R1。

## 6. 与手册的差异

1. 手册写「findings 正好 6 条」，实测 12 条，多出的 6 条是环境命中。
2. leads 不是预判的两条，原因见上一节。
3. `evtxstat` 的 7045 是 0，它读 `cases\ext\raw\System.evtx`，这个文件没导出；R3 用的是注册表 supplement，E3 命中不受影响。
4. `test02` 的 4625 是 3 条，不是控制台里看到的 4 次报错。

## 7. 截图清单

- [x] 审核两条 `/set` 成功 + `auditpol /get` 复核
- [x] `Public\Downloads`、`ProgramData\SuyingExt` 建目录与排除项
- [x] E1 `NotSigned` + Run 键查询
- [x] E2 XML 里 `pwsh` 与 `-EncodedCommand`
- [x] E3 `sc qc`、`Start=0x2`、`ImagePath`
- [x] E4 监听窗口 `listening 4445`、客户端 `connected`、`Get-NetTCPConnection` 有 Established 与 Listen
- [x] E5 `Get-LocalUser test02`
- [x] E6 `runas` 报错与成功
- [x] 快照 pre-ext
- [x] `run --case cases\ext` 输出（12 findings / 2 leads）
- [x] `evtxstat`（4624 894 / 4625 16 / 4720 2）
- [x] `findings.csv` 与 `leads.csv`

## 8. 备注

- E4 的监听进程 `svc2.exe` 是 csc 现编的，没有签名；进程 pid 14028，连接对端端口 51738。
- 监听器 accept 后 `Thread.Sleep(900000)`，15 分钟内必须跑完 run，超时就在客户端重连一次，内核仍会把新连接标成 ESTABLISHED，R5 取的是这条记录。
- `run` 不导出事件日志，这次是先 `wevtutil epl Security` 再跑 run。