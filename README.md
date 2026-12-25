# 溯影 SuyingTrace

![溯影 SuyingTrace](docs/suyingtrace-banner.png)

Windows 主机自启动取证工具。把自启动面采集下来、按规则研判，最后出一份每条结论都能回查证据行号的报告，全流程离线。

一口气讲完这个项目是怎么从零做起来的，包括踩过的坑和对应截图，看 [`docs/溯影技术复盘.md`](docs/溯影技术复盘.md)（约 8,200 字，33 张实测截图）。

## 为什么做这个

恶意程序想长期驻留，最省事的路子就是往自启动项里塞一条记录：注册表 Run 键、系统服务、计划任务、启动目录。这些位置分散在系统各处，人工逐个翻既慢又容易漏，翻完还说不清结论从哪来。

溯影把这几类位置统一采集成结构化数据（CSV），再按规则给每条打分，输出时强制带四样东西：命中条件、证据行号、人工复核步骤、置信度。报告是单个 HTML 文件，双击就能看，不联网也能打开。

## 流程

```
rules/win_p0/*.yaml
        │
        ▼
   collect ──► cases/<case>/raw、supplement、manifest.csv
        │
        ├──► timeline  → timeline.csv   统一时间线
        ├──► analyze   → findings.csv   命中
        │                leads.csv      待研判线索
        └──► report    → report/case-<case>.html（再由浏览器打印成 PDF）
```

`run` 子命令把 collect → timeline → analyze → report 串成一条。

## 环境

Windows 11（10 没测过），Python 3.12。第三方依赖只有三个：

| 包 | 用途 |
| --- | --- |
| pyyaml | 读规则 YAML |
| psutil | 进程与服务信息 |
| python-evtx | 解析 .evtx（仅 evtxstat 用） |

```powershell
# 在仓库根目录执行，依赖会一起装上
pip install -e .
```

## 快速开始

```powershell
# 1. 校验规则文件格式（必填项、名称驼峰、类型是否在支持范围内）
python -m suyingtrace rules validate -C rules\win_p0

# 2. 采一遍自启动面，落到 cases\probe
python -m suyingtrace collect -C rules\win_p0 --case cases\probe

# 3. 生成时间线、跑研判
python -m suyingtrace timeline --case cases\probe
python -m suyingtrace analyze  --case cases\probe

# 4. 出报告
python -m suyingtrace report --case cases\probe
```

已有 case 可以直接重跑后三步。想一次跑完：

```powershell
python -m suyingtrace run -C rules\win_p0\AutoRun.yaml --case cases\probe
```

其他子命令：

| 命令 | 作用 |
| --- | --- |
| `sigtest <文件>` | 看单个 PE 的签名状态（valid / unsigned / invalid / unknown） |
| `evtxstat --case <case>` | 统计 Security/System 里 4624/4625/4720/7045 的条数 |
| `selftest` | 白名单策略自测，5 条用例（白名单 4 条 + 写盘越界 1 条） |

## 实测结果

一台虚拟机上的三个快照，规则集相同：

| case | 说明 | 命中 | 线索 | 时间线 |
| --- | --- | --- | --- | --- |
| `baseline` | 干净基线 | 6 | 2 | 2012 |
| `s1` | 植入三类自启动 | 8 | 2 | 1373 |
| `s2` | 建号 + 回连 | 9 | 2 | 2328 |

基线那一列的作用是分清“系统自带”和“这次新冒出来的”。样本只有一台机器上的三份快照，不做准确率统计，报告里也不写百分比。

## 输出长什么样

- `findings.csv`：`rule_id, confidence, needs_review, object, ts_utc, evidence_refs, reason, how_to_verify`，其中 `evidence_refs` 是至少两条的 JSON 数组，分别指向 `timeline.csv` 和 `manifest.csv` 的行号。
- `leads.csv`：签名判不了、证据不足的放这里，标 `B_unknown`，不计入 findings。
- `timeline.csv`：`ts_utc, ts_local, tz, host, user, category, action, object, detail, evidence_ref`。
- `report/case-<case>.html`：六章（案件与主机 / 采集范围与规则清单 / 采集覆盖 / 时间线概览 / 可疑点 / 局限与未覆盖）加附录。

## 目录

```
src/suyingtrace/   采集、时间线、研判、报告、签名校验
rules/win_p0/      6 个规则文件（AutoRun / Service / TaskScheduler / Network / Process / Log）
docs/              设计说明与实测记录（时间线字段、研判规则、签名校验、审核策略、人工复核）
report/            HTML / PDF 报告、脱敏截图、演示视频字幕源
sample/            审核策略前后对比
scenarios/         测试场景的审核策略与配置
```

## 局限

- 只覆盖自启动面，不做内存、磁盘、注册表全量取证。
- 登录之后的进程关联没做，4688 和 PowerShell 4104 只能看到采集那一刻的快照，父子关系对不上。
- WMI 订阅这一类源不支持，manifest 里直接标 `unsupported`。
- 签名只验嵌入签名；catalog 仅探测存在性，不验 catalog 自身；`unknown` 不等于无签名，不触发规则。
- 规则是启发式，不是判决书，每条命中都要人工复核。

## 文档

`docs/03-研判规则说明.md` 写规则怎么定，`docs/06-签名校验实测.md` 写离线验签的边界，`docs/08-人工复核记录.md` 记录三条命中的复核过程与耗时，`docs/溯影技术复盘.md` 是这篇项目的长文版。

特此声明：为提高项目开发效率，除了`docs/溯影技术复盘.md`以外，其余md文档的整体框架由我将每步操作内容和实机截图喂给AI分析与构建，最终复核、修改再确认。

## 备注

改过三处：时间线 `ts_local` 原先跟着分析机时区走、`docs/metrics.md` 时间线行数口径重复扣表头、长文配图路径在 GitHub 上解析错位。三处的现象、根因、修复与验证都写在 `docs/09-修复记录.md`，其中时间换算那条做了 8,065 行逐行回归，改完老数据不用重跑。

这三处因个人能力有限，由 AI 测试优化发现并修复：AI 负责测试、定位、修改与回归验证，我负责复核结论。

## 用途

仅用于自有环境与获得授权的测试环境。