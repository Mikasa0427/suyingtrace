# 登录边界 neg2：R6 不升级、R7 不到高

- 场景编号：NEG2（Section 10 场景③）
- 执行日期：2026-12-24
- 主机 / 用户：JIANYI / JianYi（管理员 PowerShell 5.1）
- case 目录：`cases\neg2`
- 采集时间：2026-12-24T03:18:05Z ~ 03:18:10Z（本地 11:18）
- 采集结果：414 条记录，ok=312、missing=90、denied=10、unsupported=2，ok 文件合计 1114141 字节
- timeline：2052 行（logon 783、account 4）
- 导出：`cases\neg2\raw\Security.evtx`
- findings 10 条、leads 2 条

## 1. 前置

- 从 base-clean 回滚后恢复代码，`auditpol` 两条 GUID 重设并导出 `scenarios\audit-neg2.txt`（4171 字节）。
- `net accounts` 锁定阈值 10，三次失败不会锁定，没有改。
- 三个账号都只进 Users 组。

## 2. 三个点的动作

### N6　test09：建号后 2 分钟内成功登录

```powershell
net user test09 "P@ssw0rd!2027" /add
runas /user:test09 cmd    # 输对 1 次
```

建号 03:15:44Z，成功登录 03:15:59Z，间隔 15 秒。

### N7　test08：错 2 次 + 对 1 次

```powershell
net user test08 "P@ssw0rd!2027" /add
runas /user:test08 cmd    # 输错
runas /user:test08 cmd    # 输错
runas /user:test08 cmd    # 输对
```

建号 03:16:24Z，成功登录 03:16:54Z。

### N8　test07：错 3 次，不成功

```powershell
net user test07 "P@ssw0rd!2027" /add
runas /user:test07 cmd    # 输错
runas /user:test07 cmd    # 输错
runas /user:test07 cmd    # 输错
```

失败落在 03:17:18Z、03:17:20Z、03:17:22Z，没有成功登录。

## 3. 三个边界的结果

| 点 | 期望 | 实际 | 判定 |
|---|---|---|---|
| N6 test09 | R6 中、needs_review=Y、理由含 10 分钟内 4624、不升级 | F005 R6 中，reason 写「10 分钟内同账号出现 4624（03:15:59Z）」 | 符合 |
| N7 test08 | 无 R7 | 只有 F006 R6，无 R7 | 符合 |
| N8 test07 | R7 中 ×1，无高 | F008 R7 中，3 次失败后无成功 | 符合 |

## 4. 实际输出

findings 10 条：

| finding | 规则 | 对象 | 置信度 | 性质 |
|---|---|---|---|---|
| F001 | R7 | JianYi | 高 | 12/21 历史失败簇，环境命中 |
| F002 | R3 | MDCoreSvc | 高 | Defender 平台目录，环境命中 |
| F003 | R3 | WinDefend | 高 | 同上 |
| F004 | R6 | 32304 | 中 | 12/21 建号，环境命中 |
| F005 | R6 | test09 | 中 | N6 预期正例 |
| F006 | R6 | test08 | 中 | N7 建号带来，预期 |
| F007 | R6 | test07 | 中 | N8 建号带来，预期 |
| F008 | R7 | test07 | 中 | N8 预期正例 |
| F009 | R1 | ScreenCapture | 中 | 环境命中 |
| F010 | R1 | doubao | 中 | 环境命中 |

证据：

- F005：`timeline.csv#L935`（4720，EventRecordID 30950）、`#L939`（4624）
- F006：`timeline.csv#L942`（4720，EventRecordID 30967）、`#L945`（4624）
- F007：`timeline.csv#L946`（4720，EventRecordID 30984）
- F008：`timeline.csv#L947`–`L949`（三条 4625）、`raw/Security.evtx#EventRecordID=30994`

`evtxstat`：4624 = 766、4625 = 17、4720 = 4。4720 的四条是 32304（12/21）+ test09 / test08 / test07。

leads 2 条：L001 R1 OneDrive（A_only）、L002 R1 SecurityHealth（B_unknown）。

## 5. 与手册的差异

1. 手册写「findings 正好 4 条」，实测 10 条。多出的 6 条是环境命中，和基线、ext、neg1 里那 6 条是同一批对象。
2. 手册要求 `evtxstat` 看到 7045 ≥1，实测 7045 = 0，因为它读 `raw\System.evtx`，这个文件没有导出；neg2 不涉及服务安装，不影响结论。

## 6. 截图清单

- [x] 回滚后恢复 + 无 test 账号
- [x] 审核两条 `/set` 与 `audit-neg2.txt`
- [x] `net accounts` 锁定阈值 10
- [x] 三个 `net user` 建号
- [x] test09 / test08 / test07 的 `runas` 过程
- [x] `evtx` 导出与大小
- [x] `run --case cases\neg2` 输出（10 findings / 2 leads）
- [x] `evtxstat`（4624 766 / 4625 17 / 4720 4）
- [x] `findings.csv` 与 `leads.csv`

## 7. 备注

- test09 的 R6 只写「10 分钟内出现 4624」，没有因为这条关联把置信度升到高；这是 R6 的既定行为，N6 测的就是这一点。
- test08 的两次失败在 5 分钟内只有 2 次，够不上 R7 的 ≥3 次门槛，所以不出 finding。
- `runas` 的 4625 源地址是 `::1`，LogonType 为 2，和 S2 里 test01 的形态一致。