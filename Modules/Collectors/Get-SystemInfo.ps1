function Get-SystemInfo {
    [CmdletBinding()]
    param()

    Write-Log -Message "开始采集 [SystemInfo] 模块..." -Level Info

    try {
        # 1. 收集信息
        $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
        $compInfo = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
        
        # 2. 组装标准化对象
        $result = [PSCustomObject]@{
            Timestamp    = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Type         = "SystemInfo"
            Hostname     = $compInfo.Name
            OSName       = $osInfo.Caption
            OSVersion    = $osInfo.Version
            # 系统的安装时间
            OSInsatlltion = if ($osInfo.InstallDate) { $osInfo.InstallDate.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
            # 系统的架构
            OSArchitecture = $osInfo.OSArchitecture
            LastBootTime = if ($osInfo.LastBootUpTime) { $osInfo.LastBootUpTime.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
        }
        
        return $result
    }
    catch {
        Write-Log -Message "采集 SystemInfo 时发生错误: $($_.Exception.Message)" -Level Error
        return $null
    }
}
