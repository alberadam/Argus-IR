function Compare-WithBaseline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$CollectedData,

        [Parameter(Mandatory=$true)]
        [string]$BaselineFile
    )

    Write-Log -Message "开始执行 [Compare-WithBaseline] 分析模块..." -Level Info

    # ==========================================
    # 状态 1：学习模式 (建立基线)
    # ==========================================
    if (-not (Test-Path -Path $BaselineFile)) {
        Write-Log -Message "未找到历史基线，正在将当前数据保存为初始黄金基线..." -Level Warn
        
        try {
            # 动态提取基线文件所在的目录，如果不存在则自动创建
            $baselineDir = Split-Path $BaselineFile -Parent
            if (-not (Test-Path -Path $baselineDir)) {
                $null = New-Item -ItemType Directory -Path $baselineDir -Force
            }
            
            $jsonString = $CollectedData | ConvertTo-Json -Depth 10
            $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
            [System.IO.File]::WriteAllText($BaselineFile, $jsonString, $utf8NoBom)
            
            Write-Log -Message "黄金基线创建成功！请在系统疑似被感染后再运行此工具进行对比。" -Level Success
        } catch {
            Write-Log -Message "保存基线失败: $($_.Exception.Message)" -Level Error
        }
        
        return @() # 第一次运行，没有告警，返回空数组
    }

    # ==========================================
    # 状态 2：狩猎模式 (对比异常)
    # ==========================================
    Write-Log -Message "正在加载历史黄金基线进行差异对比..." -Level Info
    $alerts = @()

    try {
        # 强制使用 UTF-8 编码读取无 BOM 的基线文件，防止中文字符变为乱码引发误报
        $baselineJson = [System.IO.File]::ReadAllText($BaselineFile, [System.Text.Encoding]::UTF8)
        $baselineData = $baselineJson | ConvertFrom-Json
        
        # 步骤 2.1: 提取基线中的持久化“指纹库”
        $baselineSignatures = @()
        foreach ($item in $baselineData) {
            # 健壮性检查：先确认对象包含 Type 属性，再去 match
            if ('Type' -in $item.psobject.Properties.Name -and $item.Type -match "Registry_RunKey|ScheduledTask|WMI_Subscription") {
                $baselineSignatures += "$($item.Type)|$($item.Source)|$($item.Name)"
            }
        }

        # 步骤 2.2: 遍历当前采集的数据，寻找不在指纹库中的“不速之客”
        foreach ($currentItem in $CollectedData) {
            if ('Type' -in $currentItem.psobject.Properties.Name -and $currentItem.Type -match "Registry_RunKey|ScheduledTask|WMI_Subscription") {
                
                $currentSig = "$($currentItem.Type)|$($currentItem.Source)|$($currentItem.Name)"
                
                # 修复核心 BUG：数组放左边！
                if ($baselineSignatures -notcontains $currentSig) {
                    
                    # 扁平化追加属性，方便导出
                    $currentItem | Add-Member -MemberType NoteProperty -Name "Alert_Type" -Value "新增持久化" -Force
                    $currentItem | Add-Member -MemberType NoteProperty -Name "Alert_Severity" -Value "HIGH" -Force
                    
                    $alerts += $currentItem
                }
            }
        }

        if ($alerts.Count -gt 0) {
            Write-Log -Message "基线对比完毕: 警报！发现 $($alerts.Count) 个新增持久化异常！" -Level Error
        } else {
            Write-Log -Message "基线对比完毕: 系统干净，未发现新增持久化项。" -Level Success
        }

        return $alerts

    } catch {
        Write-Log -Message "基线对比分析时发生错误: $($_.Exception.Message)" -Level Error
        return @()
    }
}