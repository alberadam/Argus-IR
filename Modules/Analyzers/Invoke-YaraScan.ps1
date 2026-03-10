function Invoke-YaraScan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$CollectedData,

        [string]$YaraExePath,
        [string]$YaraRulePath
    )

    Write-Log -Message "开始执行 [Invoke-YaraScan] YARA 深度特征扫描模块..." -Level Info
    $yaraAlerts = @()

    # 1. 环境校验
    if (-not (Test-Path -Path $YaraExePath) -or -not (Test-Path -Path $YaraRulePath)) {
        Write-Log -Message "未找到 YARA 引擎 (yara64.exe) 或规则文件 (.yar)，跳过 YARA 扫描。" -Level Warn
        return @()
    }

    try {
        # 2. 从采集数据中提取需要扫描的高价值文件路径 (精准制导)
        $targetFiles = @()
        foreach ($item in $CollectedData) {
            $props = $item.psobject.Properties.Name
            
            # 提取正在运行的进程可执行文件
            if ($item.Type -eq "Process" -and 'Path' -in $props -and -not [string]::IsNullOrWhiteSpace($item.Path)) {
                if (Test-Path -Path $item.Path) { $targetFiles += $item.Path }
            }
            # 提取 Temp 目录近期出现的高危文件
            elseif ($item.Type -eq "FileTrace_SuspiciousTemp" -and 'Directory' -in $props -and 'FileName' -in $props) {
                $fullPath = Join-Path -Path $item.Directory -ChildPath $item.FileName
                if (Test-Path -Path $fullPath) { $targetFiles += $fullPath }
            }
        }

        # 去重，防止同一个文件被扫描多次
        $targetFiles = $targetFiles | Select-Object -Unique
        Write-Log -Message "YARA 引擎准备就绪，即将对 $($targetFiles.Count) 个高危靶点进行深度特征匹配..." -Level Debug

        if ($targetFiles.Count -eq 0) { return @() }

        # 3. 调用 YARA 引擎执行扫描
        foreach ($file in $targetFiles) {
            # 组合执行命令: yara64.exe rule.yar "C:\path\to\file.exe"
            # 2>$null 忽略 YARA 遇到无权限文件时的错误输出
            $yaraOutput = & $YaraExePath $YaraRulePath $file 2>$null

            if ($null -ne $yaraOutput) {
                # 解析 YARA 输出 (格式例如: Suspicious_Mimikatz_Keyword C:\Temp\mimi.exe)
                foreach ($line in $yaraOutput) {
                    if ($line -match "^(?<RuleName>\w+)\s+(?<FilePath>.+)$") {
                        $ruleName = $Matches['RuleName']
                        $filePath = $Matches['FilePath']

                        # 命中特征！生成标准告警对象
                        $yaraAlerts += [PSCustomObject]@{
                            Type           = "Yara_Match"
                            Alert_Type     = "YARA命中: $ruleName"
                            Alert_Severity = "CRITICAL"
                            Value          = $filePath
                            Description    = "文件内容命中了 YARA 恶意代码特征库"
                            TimeCreated    = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
                            MITRE_Tactic   = "TA0005 - Defense Evasion (防御规避)" 
                            MITRE_Technique= "T1027 - Obfuscated Files or Information"
                        }
                    }
                }
            }
        }

        if ($yaraAlerts.Count -gt 0) {
            Write-Log -Message "YARA 扫描完毕: 极度危险！在 $($yaraAlerts.Count) 个文件中发现了恶意特征！" -Level Error
        } else {
            Write-Log -Message "YARA 扫描完毕: 系统核心靶点未命中已知恶意文件特征。" -Level Success
        }

        return $yaraAlerts

    } catch {
        Write-Log -Message "执行 YARA 扫描时发生错误: $($_.Exception.Message)" -Level Error
        return @()
    }
}