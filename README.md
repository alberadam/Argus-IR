# 🛡️ Argus-IR: Enterprise-Grade Automated Threat Hunting & IR Framework

**Argus-IR** 是一款基于 PowerShell 和原生 Windows API 构建的无代理（Agentless）自动化威胁狩猎与应急响应框架。其设计核心是“数据采集与逻辑分析分离”，旨在为安全运营中心（SOC）和应急响应团队提供轻量、隐蔽的终端取证工具。

## 应用场景 (Use Cases)

- **已失陷主机极速取证**：一键提取进程、网络连接、注册表和事件日志的快照。
- **高阶威胁狩猎**：定期扫描无文件木马、影子账户、WMI 订阅后门及安全配置篡改。
- **零信任基线核查**：在无法部署 EDR 客户端的隔离网/工控网中作为轻量探针使用。

## 核心架构：三层模型

项目严格遵循模块化设计，分为三个独立子系统：

1. **Collectors（采集层）**：采集系统原始数据（如进程、网络、注册表、日志），输出标准化对象。
2. **Analyzers（分析层）**：通过基线对比、IOC 正则匹配、YARA 扫描进行威胁检测，并映射 MITRE ATT&CK 标签。
3. **Exporters（导出层）**：输出 JSON、分类 CSV 报表和 HTML 格式的战术时间线。

## 🚀 快速上手 (Quick Start)

### 1. 环境要求
- Windows 10 / Windows Server 2012 及以上
- PowerShell 5.1 及以上
- yary64.exe程序需要放在Rules/yara下
>yara引擎下载地址:https://github.com/VirusTotal/yara/releases
- **必须以管理员权限运行**

### 2. 执行扫描
将本项目克隆至目标主机，在管理员 PowerShell 中执行：
```powershell
powershell -ExecutionPolicy Bypass -File .\Argus-IR.ps1
```

### 3. 查看结果
扫描完成后，进入 `Output\Session_<Timestamp>\` 目录：
- `RawData/CsvReports/`：全量底稿数据，可用于 Excel 透视分析。
- `Reports/Alerts_BaselineDiff.json`：高危告警的 JSON 原始数据。
- **`Reports/Threat_Timeline.html`**：带 MITRE ATT&CK 标签的可视化时间线（推荐打开查看）。

## ⚙️ 配置说明：Config.json

工具的所有运行时行为由根目录下的 `Config.json` 控制，主要模块如下：

| 模块 | 说明 |
|------|------|
| `Global` | 全局设置（如并发线程预留、权限强制检查） |
| `Collectors` | 启用的采集器列表（如进程、网络、持久化后门） |
| `Analyzers` | 启用的分析器（基线对比、IOC 匹配、YARA 扫描、MITRE 打标） |
| `Exporters` | 输出格式的详细设置（JSON 压缩、CSV 启用、HTML 开关） |

### 常用配置示例（可据此修改）：
```json
{
  "Collectors": {
    "Enabled": ["SystemInfo", "ProcessDetail", "NetworkForensics", "EventLogs"]
  },
  "Analyzers": {
    "Enabled": ["CompareWithBaseline", "FindIOCs", "MapMitreTechnique"],
    "EnableYara": false
  }
}
```
> 完整配置项请直接查看仓库中的 [`Config.json`](Config.json)。当前 v1.0 版本中，部分高级选项（如 `MaxThreads`）为占位符，将在 v2.0 中生效以保证配置向前兼容。

## 🛠️ 二次开发与扩展指南

Argus-IR 的解耦架构使得扩展新功能非常简单，无需修改主引擎代码。

### 如何新增一个采集器？
假设你想采集当前系统的共享文件夹列表：

1. 在 `Modules\Collectors\` 下新建 `Get-ShareFolders.ps1`。
2. 编写函数，返回 `PSCustomObject` 数组，并**必须包含 `Type` 属性**（用于后续 CSV 分类）：
   ```powershell
   function Get-ShareFolders {
       $results = @()
       $shares = Get-WmiObject -Class Win32_Share
       foreach ($share in $shares) {
           $results += [PSCustomObject]@{
               Type        = "Config_ShareFolder"
               Name        = $share.Name
               Path        = $share.Path
               Description = $share.Description
           }
       }
       return $results
   }
   ```
3. 在 `Config.json` 的 `Collectors.Enabled` 中添加 `"ShareFolders"`。再次运行主程序，新模块即被自动加载。

### 如何扩充 IOC 规则？
编辑 `Rules\ioc_rules.csv`，按以下格式追加新规则（支持正则表达式）：
```
规则名称,目标数据类型,目标匹配字段,匹配模式(Regex/Exact),特征字符串
```
> 新增规则后，建议同步在 `Modules\Analyzers\Map-MitreTechnique.ps1` 中添加对应的 MITRE ATT&CK 标签映射。

## 🗺️ 未来演进路线图 (Roadmap v2.0)

当前 v1.0（MVP）已验证核心架构的稳定性。v2.0 将向数据驱动防御演进：

- [ ] **配置特性落地**：利用 RunspacePool 实现真实多线程并发，支持动态模式切换和主题渲染。
- [ ] **规则与引擎彻底解耦**：将硬编码的战术映射替换为外部威胁情报库。
- [ ] **CI/CD 情报流水线**：自动化从开源社区（如 SigmaHQ、Signature-Base）拉取并编译最新规则。
- [ ] **内存深度取证**：通过 Windows API 读取进程内存，配合 YARA 检测无文件恶意软件。

---

*Developed for blue team operations.*
