function Find-IOCs {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$CollectedData,

        [Parameter(Mandatory=$true)]
        [string]$RuleFilePath
    )

    Write-Log -Message "开始执行 [Find-IOCs] 威胁情报匹配模块..." -Level Info
    $alerts = @()

    if (-not (Test-Path -Path $RuleFilePath)) {
        Write-Log -Message "未找到 IOC 规则文件: $RuleFilePath ，跳过匹配。" -Level Warn
        return @()
    }

    try {
        # 读取 CSV 规则 (确保包含在 try-catch 中防止格式错误)
        $rules = Import-Csv -Path $RuleFilePath -Encoding UTF8

        Write-Log -Message "成功加载 $($rules.Count) 条 IOC 规则，开始深度匹配..." -Level Debug

        # 遍历我们采集到的所有数据 (几百条进程、网络连接等)
        foreach ($item in $CollectedData) {
            
            # 对每一条数据，遍历所有的规则去套
            foreach ($rule in $rules) {
                $targetField = $rule.TargetField
                
                # 安全校验：确保对象不为空，且它的属性列表中包含我们要找的 TargetField
                if ($null -ne $item -and $null -ne $item.psobject -and ($item.psobject.Properties.Name -contains $targetField)) {
                    
                    # 确保该属性的值不为空
                    if ($null -ne $item.$targetField) {
                        $isMatch = $false
                        $fieldValue = [string]$item.$targetField

                        # ==========================================
                        # 核心匹配判定逻辑
                        # ==========================================
                        if ($rule.PatternType -eq "Regex") {
                            if ($fieldValue -match $rule.Pattern) {
                                $isMatch = $true
                            }
                        } elseif ($rule.PatternType -eq "Exact") {
                            if ($fieldValue -eq $rule.Pattern) {
                                $isMatch = $true
                            }
                        }
                        

                        # 如果匹配成功，生成高级告警对象
                        if ($isMatch) {
                            # 复制原对象，防止污染原始数据
                            $alertItem = $item | Select-Object *
                            $alertItem | Add-Member -MemberType NoteProperty -Name "Alert_Type" -Value "IOC命中: $($rule.RuleName)" -Force
                            $alertItem | Add-Member -MemberType NoteProperty -Name "Alert_Severity" -Value "CRITICAL" -Force
                            
                            $alerts += $alertItem
                            # 一旦某条数据命中了一条规则，就可以跳出内层循环，不再用其他规则去套它了，提升性能
                            break 
                        }
                    }
                }
            }
        }

        if ($alerts.Count -gt 0) {
            Write-Log -Message "威胁情报匹配完毕: 极度危险！发现 $($alerts.Count) 个 IOC 命中！" -Level Error
        } else {
            Write-Log -Message "威胁情报匹配完毕: 未命中已知恶意特征。" -Level Success
        }

        return $alerts

    } catch {
        Write-Log -Message "IOC 匹配分析时发生错误: $($_.Exception.Message)" -Level Error
        return @()
    }
}