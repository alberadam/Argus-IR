function Get-EventLogs {
    [CmdletBinding()]
    param(
        # 为了防止日志过多，我们默认只采集过去 24 小时的事件，最多 500 条
        [int]$HoursPast = 24,
        [int]$MaxEvents = 500
    )

    Write-Log -Message "开始采集 [EventLogs] 模块..." -Level Info
    $eventResults = @()

    try {
        # 定义我们的“黄金事件 ID”字典
        $targetIDs = @(4624, 4625, 4688, 7045, 1102)
        $startTime = (Get-Date).AddHours(-$HoursPast)

        # 构建高性能过滤哈希表
        $filter = @{
            LogName   = @('Security', 'System')
            Id        = $targetIDs
            StartTime = $startTime
        }

        Write-Log -Message "正在通过底层引擎检索过去 $HoursPast 小时内的高危事件日志..." -Level Debug
        
        # 核心：使用 Get-WinEvent，极其高效
        $events = Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction SilentlyContinue

        if ($null -ne $events) {
            foreach ($ev in $events) {
                # 提示：Windows 事件的 Message 通常包含极多换行符（长篇大论）。
                # 为了让我们的 JSON 和以后的 CSV 保持整洁，我们需要把换行符替换成空格。
                $cleanMessage = if (-not [string]::IsNullOrEmpty($ev.Message)) { 
                    $ev.Message -replace "`r`n|`n|`r", " " 
                } else { 
                    "No Message" 
                }

                $eventResults += [PSCustomObject]@{
                    Type        = "EventLog"
                    EventId     = $ev.Id
                    LogName     = $ev.LogName
                    Provider    = $ev.ProviderName
                    TimeCreated = if ($ev.TimeCreated) { $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
                    Message     = $cleanMessage.Trim()
                }
            }
        }

        Write-Log -Message "事件日志采集完毕: 共抓取 $($eventResults.Count) 条高价值记录。" -Level Success
        return $eventResults

    } catch {
        Write-Log -Message "采集 EventLogs 时发生错误: $($_.Exception.Message)" -Level Error
        return @()
    }
}