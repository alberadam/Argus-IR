function Convert-ToTimeline {
    [CmdletBinding()]
    param([array]$AlertData)

    $timelineEvents = @()

    foreach ($item in $AlertData) {
        # 提前获取该对象所有的属性名集合，速度更快
        $props = $item.psobject.Properties.Name

        # 1. 严格模式安全提取：时间
        $eventTime = $null
        if ('CreationTime' -in $props -and $null -ne $item.CreationTime) { $eventTime = $item.CreationTime }
        elseif ('TimeCreated' -in $props -and $null -ne $item.TimeCreated) { $eventTime = $item.TimeCreated }
        elseif ('Timestamp' -in $props -and $null -ne $item.Timestamp) { $eventTime = $item.Timestamp }
        
        if ([string]::IsNullOrWhiteSpace($eventTime)) { $eventTime = "Unknown / Boot Time" }

        # 2. 严格模式安全提取：描述
        $eventDesc = ""
        if ('CommandLine' -in $props -and $null -ne $item.CommandLine) { 
            $eventDesc = "执行命令: $($item.CommandLine)" 
        }
        elseif ('Message' -in $props -and $null -ne $item.Message) { 
            $eventDesc = "事件日志: $($item.Message.Substring(0, [math]::Min($item.Message.Length, 150)))..." 
        }
        elseif ('Value' -in $props -and $null -ne $item.Value) { 
            $eventDesc = "落地特征: $($item.Value)" 
        }

        $timelineEvents += [PSCustomObject]@{
            Time      = $eventTime
            Category  = $item.Type
            AlertType = $item.Alert_Type
            Severity  = $item.Alert_Severity
            Tactic    = $item.MITRE_Tactic
            Details   = $eventDesc
        }
    }

    # 按时间戳排序 (排除未知时间的)
    $sortedTimeline = $timelineEvents | Sort-Object Time
    return $sortedTimeline
}