function Get-NetworkForensics {
    [CmdletBinding()]
    param()

    Write-Log -Message "开始采集 [NetworkForensics] 模块..." -Level Info
    
    $networkResults = @()

    try {
        # ==========================================
        # 1. 采集活动的 TCP 连接并关联进程名
        # ==========================================
        # 使用 ErrorAction 防止在某些精简版系统上报错
        $tcpConnections = Get-NetTCPConnection -ErrorAction SilentlyContinue

        foreach ($conn in $tcpConnections) {
            # 尝试通过 PID 逆向解析出进程名称，方便后续分析
            $procName = "Unknown"
            if ($conn.OwningProcess -ne 0) {
                try {
                    $proc = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
                    if ($proc) { $procName = $proc.Name }
                } catch {}
            }

            $networkResults += [PSCustomObject]@{
                Type        = "Network_TCP"
                LocalIP     = $conn.LocalAddress
                LocalPort   = $conn.LocalPort
                RemoteIP    = $conn.RemoteAddress
                RemotePort  = $conn.RemotePort
                State       = $conn.State
                ProcessId   = $conn.OwningProcess
                ProcessName = $procName
            }
        }

        # ==========================================
        # 2. 实战防守题：采集 DNS 解析缓存
        # ==========================================
        try {
            # 加上 ErrorAction 防止在不支持该命令的老系统上直接报错崩溃
            $dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue
            
            if ($null -ne $dnsCache) {
                foreach ($dnsResult in $dnsCache) {
                    # 使用 += 将组装好的对象直接推入结果数组中
                    $networkResults += [PSCustomObject]@{
                        Type        = "DNS_Cache"
                        Entry       = $dnsResult.Entry
                        Data        = $dnsResult.Data
                        # 为了和上面的 TCP 对象字段对齐，我们可以给空缺字段补 $null
                        LocalIP     = $null
                        LocalPort   = $null
                        RemoteIP    = $null
                        RemotePort  = $null
                        State       = $null
                        ProcessId   = $null
                        ProcessName = $null
                    }
                }
            }
        } catch {
            Write-Log -Message "读取 DNS 缓存失败 (可能系统版本不支持): $($_.Exception.Message)" -Level Warn
        }

        Write-Log -Message "网络信息采集完毕: 共抓取 $($networkResults.Count) 条记录。" -Level Success
        return $networkResults
    }
    catch {
        Write-Log -Message "采集 NetworkForensics 时发生错误: $($_.Exception.Message)" -Level Error
        return $null
    }
}
