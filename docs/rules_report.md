# 规则校验报告（Section 1）

## 一、校验器输出

命令：`python -m suyingtrace rules validate -C rules\win_p0`

```
=== 溯影 SuyingTrace 规则最小校验 ===
规则目录：C:\suyingtrace\rules\win_p0
文件数：6    artifact 数：7    source 总数：37

【一、统计表】
文件                artifact 名           source 数  各类型数量                                 是否属于支持范围
AutoRun.yaml        WindowsAutoRun        16         PATH×2、REGISTRY_KEY×8、REGISTRY_VALUE×6   是
AutoRun.yaml        WindowsPolicyScripts  3          PATH×1、REGISTRY_KEY×2                     是
Log.yaml            WindowsLogs           1          PATH×1                                     是
Network.yaml        WindowsNetwork        4          COMMAND×4                                  是
Process.yaml        WindowsProcess        5          COMMAND×4、WMI×1                           否（WMI 不支持）
Service.yaml        WindowsServices       4          COMMAND×2、WMI×1、REGISTRY_KEY×1           否（WMI 不支持）
TaskScheduler.yaml  WindowsTaskScheduler  4          COMMAND×1、PATH×1、REGISTRY_KEY×1、FILE×1  是
注：支持范围 = 采集器支持的 5 类数据源（FILE、PATH、REGISTRY_KEY、REGISTRY_VALUE、COMMAND）；WMI 不支持。

【二、问题清单】
（无）共 0 条问题
```

## 二、人工发现

> 以下为人工看规则时发现，非校验器输出。

- AutoRun.yaml：`%%users_appdata%%\Microsoft\Windows\Start` 缺了 `Menu\Programs\Startup`（应为 `%%users_appdata%%\Microsoft\Windows\Start Menu\Programs\Startup`）。
