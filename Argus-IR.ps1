[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$ConfigPath = ".\Config.json",
    [switch]$QuickMode,
    [string]$OutputPath = ".\Output"
)

# 1. 强类型环境设置
Set-StrictMode -Version Latest

# ==========================================
# 第一阶段：优先加载核心辅助模块 (Helpers)
# ==========================================
$scriptPath = $PSScriptRoot
$helpersPath = Join-Path -Path $scriptPath -ChildPath "Modules\Helpers"

if (Test-Path -Path $helpersPath) {
    $helperFiles = Get-ChildItem -Path $helpersPath -Filter "*.ps1"
    foreach ($file in $helperFiles) {
        . $file.FullName
    }
} else {
    Write-Error "致命错误: 找不到 Helpers 目录。工具完整性受损！"
    exit 1
}

# 从现在开始，全面使用 Write-Log
Write-Log -Message "Argus-IR 启动，成功加载 $($helperFiles.Count) 个辅助模块。" -Level Info

# 权限校验
$Global:IsAdmin = Test-AdminPrivilege
if ($Global:IsAdmin) {
    Write-Log -Message "权限校验通过: 当前运行在 Administrator 权限。" -Level Success
} else {
    Write-Log -Message "权限告警: 当前为普通用户，部分高级采集功能将受限！" -Level Warn
}

# ==========================================
# 第二阶段：解析配置与环境初始化
# ==========================================
if (-not (Test-Path -Path $ConfigPath)) {
    Write-Log -Message "找不到配置文件 '$ConfigPath'。" -Level Error
    exit 1
}

try {
    $Global:ArgusConfig = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
    Write-Log -Message "成功加载配置文件，最大线程数: $($Global:ArgusConfig.General.MaxThreads)" -Level Debug
} catch {
    Write-Log -Message "解析 Config.json 失败: $($_.Exception.Message)" -Level Error
    exit 1
}

$sessionTime = Get-Date -Format "yyyyMMdd_HHmmss"
$Global:SessionOutputDir = Join-Path -Path $OutputPath -ChildPath "Session_$sessionTime"
$rawDataDir = Join-Path -Path $Global:SessionOutputDir -ChildPath "RawData"
$reportsDir = Join-Path -Path $Global:SessionOutputDir -ChildPath "Reports"

try {
    $null = New-Item -ItemType Directory -Path $rawDataDir -Force
    $null = New-Item -ItemType Directory -Path $reportsDir -Force
    Write-Log -Message "输出目录初始化完毕: $Global:SessionOutputDir" -Level Info
} catch {
    Write-Log -Message "无法创建输出目录: $($_.Exception.Message)" -Level Error
    exit 1
}

# ==========================================
# 第三阶段：执行采集
# ==========================================
Write-Log -Message "环境初始化完成，准备进入采集阶段..." -Level Success

$collectorsPath = Join-Path -Path $scriptPath -ChildPath "Modules\Collectors"

if (Test-Path -Path $collectorsPath) {
    $collectFiles = Get-ChildItem -Path $collectorsPath -Filter "*.ps1"
    foreach ($file in $collectFiles) {
        . $file.FullName
    }
    Write-Log -Message "加载了 $($collectFiles.Count) 个采集器脚本。" -Level Info
} else {
    Write-Log -Message "致命错误: 找不到 Collectors 目录。工具完整性受损！" -Level Error
    exit 1
}

# 初始化一个空数组，用来存放所有模块采集回来的对象
$Global:AllResults = @()

Write-Log -Message "开始按配置调度采集模块..." -Level Info

# 遍历 JSON 配置文件中启用的模块列表
foreach ($moduleName in $Global:ArgusConfig.Collectors.Enabled) {
    $funcName = "Get-$moduleName"
    
    if (Get-Command -Name $funcName -ErrorAction SilentlyContinue) {
        $result = & $funcName
        if ($null -ne $result) {
            $Global:AllResults += $result
        }
    } else {
        Write-Log -Message "跳过模块 '$moduleName': 找不到对应的函数 '$funcName'。" -Level Warn
    }
}

Write-Log -Message "所有启用的采集模块执行完毕！共收集到 $($Global:AllResults.Count) 组数据。" -Level Success

$analyzersPath = Join-Path -Path $scriptPath -ChildPath "Modules\Analyzers"
if (Test-Path -Path $analyzersPath) {
    Get-ChildItem -Path $analyzersPath -Filter "*.ps1" | ForEach-Object { . $_.FullName }
    Write-Log -Message "加载了 Analyzers 目录脚本。" -Level Info
}

# ==========================================
# (新增) 第 3.5 阶段：分析与威胁狩猎
# ==========================================
Write-Log -Message "进入数据分析阶段..." -Level Info

$Global:AllAlerts = @()
# 1. 调用基线对比引擎
if ("CompareWithBaseline" -in $Global:ArgusConfig.Analyzers.Enabled) {
    $baselineFilePath = $Global:ArgusConfig.Analyzers.BaselinePath + "\system_baseline.json"
    
    # 将采集结果和配置文件里的基线路径传给分析器
    $diffAlerts = @(Compare-WithBaseline -CollectedData $Global:AllResults -BaselineFile $baselineFilePath)
    
    if ($diffAlerts.Count -gt 0) {
        $Global:AllAlerts += $diffAlerts
    }
}
# 2. 调用 IOC 威胁情报匹配引擎 (请检查这一段是否加进去了！)
if ("FindIOCs" -in $Global:ArgusConfig.Analyzers.Enabled) {
    $iocRulePath = Join-Path -Path $scriptPath -ChildPath "Rules\ioc_rules.csv"
    
    # 调用刚写的 Find-IOCs
    $iocAlerts = @(Find-IOCs -CollectedData $Global:AllResults -RuleFilePath $iocRulePath)
    
    if ($iocAlerts.Count -gt 0) {
        $Global:AllAlerts += $iocAlerts
    }
}
# 3. 调用 YARA 特征码引擎
    if ("InvokeYaraScan" -in $Global:ArgusConfig.Analyzers.Enabled) {
        $yaraExe = Join-Path -Path $scriptPath -ChildPath "Rules\yara\yara64.exe"
        $yaraRule = Join-Path -Path $scriptPath -ChildPath "Rules\yara\index.yar"
        
        $yaraResults = @(Invoke-YaraScan -CollectedData $Global:AllResults -YaraExePath $yaraExe -YaraRulePath $yaraRule)
        if ($yaraResults.Count -gt 0) {
            $Global:AllAlerts += $yaraResults
        }
    }
# 4. 调用 MITRE ATT&CK 战术映射 (必须放在所有告警生成之后)
if ("MapMitreTechnique" -in $Global:ArgusConfig.Analyzers.Enabled -and $Global:AllAlerts.Count -gt 0) {
    $Global:AllAlerts = @(Map-MitreTechnique -AlertData $Global:AllAlerts)
}

# ==========================================
# 第四阶段：数据导出与落地
# ==========================================
Write-Log -Message "准备对采集结果进行归档..." -Level Info

# 加载 Exporters 模块
$exportersPath = Join-Path -Path $scriptPath -ChildPath "Modules\Exporters"
if (Test-Path -Path $exportersPath) {
    Get-ChildItem -Path $exportersPath -Filter "*.ps1" | ForEach-Object { . $_.FullName }
} else {
    Write-Log -Message "未找到 Exporters 目录，跳过导出步骤。" -Level Warn
}

# ----------------- 导出 JSON -----------------
$finalJsonPath = Join-Path -Path $rawDataDir -ChildPath "Argus-IR_FullResult.json"
$isCompress = if ($Global:ArgusConfig.Exporters.Json.Compress -eq $true) { $true } else { $false }

if (Get-Command -Name "Export-Json" -ErrorAction SilentlyContinue) {
    if ($isCompress) {
        Export-Json -Data $Global:AllResults -OutputPath $finalJsonPath -Compress
    } else {
        Export-Json -Data $Global:AllResults -OutputPath $finalJsonPath
    }
    
    if ($Global:AllAlerts.Count -gt 0) {
        $alertJsonPath = Join-Path -Path $reportsDir -ChildPath "Alerts_BaselineDiff.json"
        Export-Json -Data $Global:AllAlerts -OutputPath $alertJsonPath
        Write-Log -Message "请立即查看告警报告: $alertJsonPath" -Level Warn
    }
}

# ----------------- 导出 CSV -----------------
if (Get-Command -Name "Export-CsvReport" -ErrorAction SilentlyContinue) {
    
    # 1. 导出全量数据的 CSV 分类表
    $csvRawDir = Join-Path -Path $rawDataDir -ChildPath "CsvReports"
    Export-CsvReport -Data $Global:AllResults -OutputDirectory $csvRawDir
    
    # 2. 如果有告警，单独把告警数据也导出一份 CSV
    if ($Global:AllAlerts.Count -gt 0) {
        $csvAlertDir = Join-Path -Path $reportsDir -ChildPath "CsvAlerts"
        Export-CsvReport -Data $Global:AllAlerts -OutputDirectory $csvAlertDir
        Write-Log -Message "CSV 告警分类报表已生成至: $csvAlertDir" -Level Warn
    }
}

# ----------------- (新增) 导出 HTML 时间线 -----------------
if ((Get-Command -Name "Convert-ToTimeline" -ErrorAction SilentlyContinue) -and 
    (Get-Command -Name "Export-HtmlTimeline" -ErrorAction SilentlyContinue)) {
    
    if ($Global:AllAlerts.Count -gt 0) {
        $htmlPath = Join-Path -Path $reportsDir -ChildPath "Threat_Timeline.html"
        # 1. 转换数据
        $timelineEvents = Convert-ToTimeline -AlertData $Global:AllAlerts
        # 2. 渲染网页
        Export-HtmlTimeline -TimelineData $timelineEvents -OutputPath $htmlPath
    }
}
Write-Log -Message "=== Argus-IR 执行完毕 ===" -Level Success
