function Get-ProcessDetail {
    [CmdletBinding()]
    param()

    Write-Log -Message "开始采集 [ProcessDetail] 模块..." -Level Info
    
    $processResults = @()

    try {
        # 核心：使用 CIM 类获取进程，只采集，不判断
        $processes = Get-CimInstance -ClassName Win32_Process -ErrorAction Stop

        foreach ($proc in $processes) {
            $processResults += [PSCustomObject]@{
                Type            = "Process"
                ProcessId       = $proc.ProcessId
                ParentProcessId = $proc.ParentProcessId
                Name            = $proc.Name
                Path            = $proc.ExecutablePath
                CommandLine     = $proc.CommandLine
                # 统一日期格式
                CreationTime    = if ($proc.CreationDate) { $proc.CreationDate.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
            }
        }
        
        Write-Log -Message "进程信息采集完毕: 共抓取 $($processResults.Count) 个活动进程。" -Level Success

        return $processResults
    }
    catch {
        Write-Log -Message "采集 ProcessDetail 时发生错误: $($_.Exception.Message)" -Level Error
        return $null
    }
}
