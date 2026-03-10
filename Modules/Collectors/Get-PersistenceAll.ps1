function Get-PersistenceAll {
    [CmdletBinding()]
    param()

    Write-Log -Message "开始采集 [PersistenceAll] 模块..." -Level Info
    
    $persistenceResults = @()

    try {
        # ==========================================
        # 1. 采集注册表 Run 键
        # ==========================================
        $regPaths = @(
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
        )
        
        foreach ($path in $regPaths) {
            # 加上 ErrorAction 防止某些键不存在导致报错
            $regItem = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
            if ($null -ne $regItem) {
                # 遍历对象的所有属性，过滤掉 PowerShell 自带的系统属性 (PSPath, PSChildName 等)
                $regItem.psobject.properties | Where-Object { $_.Name -notmatch '^PS' } | ForEach-Object {
                    $persistenceResults += [PSCustomObject]@{
                        Type        = "Registry_RunKey"
                        Source      = $path
                        Name        = $_.Name
                        Value       = $_.Value
                        Description = "注册表自启动项"
                    }
                }
            }
        }

        # ==========================================
        # 2. 采集非微软的计划任务
        # ==========================================
        try {
            # 过滤掉路径中包含 Microsoft 的任务，只关注第三方或恶意的
            $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskPath -notmatch "\\Microsoft" }
            
            foreach ($task in $tasks) {
                # 获取任务触发的执行动作 (如执行什么 exe)
                # 直接筛选具有 Execute 属性的动作，并把执行路径和参数拼接起来
                $actionExec = ($task.Actions | Where-Object { $null -ne $_.Execute } | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join " | "
                
                $persistenceResults += [PSCustomObject]@{
                    Type        = "ScheduledTask"
                    Source      = $task.TaskPath
                    Name        = $task.TaskName
                    Value       = $actionExec
                    Description = "非微软计划任务"
                }
            }
        }
        catch {
            Write-Log -Message "采集计划任务时出错: $($_.Exception.Message)" -Level Warn
        }

        # ==========================================
        # 3. 高级：WMI 事件订阅采集
        # ==========================================
        if ($Global:IsAdmin) {
            Write-Log -Message "正在执行高级 WMI 持久化扫描..." -Level Debug
            try {
                # 查询恶意的事件消费者 (通常是执行命令行或脚本)
                $consumers = Get-CimInstance -Namespace "root\subscription" -ClassName __EventConsumer -ErrorAction SilentlyContinue
                
                foreach ($consumer in $consumers) {
                # 严格模式下的安全探测：先判断属性是否存在，不存在则给个默认值
                $consumerClass = if ('CreationClassName' -in $consumer.psobject.Properties.Name) { $consumer.CreationClassName } else { "UnknownClass" }
                $consumerName  = if ('Name' -in $consumer.psobject.Properties.Name) { $consumer.Name } else { "UnknownName" }
                $consumerText  = if ('CommandLineTemplate' -in $consumer.psobject.Properties.Name) { $consumer.CommandLineTemplate } 
                                 elseif ('ScriptText' -in $consumer.psobject.Properties.Name) { $consumer.ScriptText } 
                                 else { "N/A" }

                $persistenceResults += [PSCustomObject]@{
                    Type        = "WMI_Subscription"
                    Source      = "root\subscription\$consumerClass"
                    Name        = $consumerName
                    Value       = $consumerText
                    Description = "WMI 事件订阅持久化 (高级无文件后门)"
                    }
                }
            }
            catch {
                Write-Log -Message "WMI 订阅采集出错: $($_.Exception.Message)" -Level Warn
            }
        } else {
            Write-Log -Message "权限不足，跳过 WMI 持久化扫描。" -Level Warn
        }

        return $persistenceResults
    }
    catch {
        Write-Log -Message "采集 PersistenceAll 发生致命错误: $($_.Exception.Message)" -Level Error
        return $null
    }
}