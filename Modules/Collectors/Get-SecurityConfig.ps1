function Get-SecurityConfig {
    [CmdletBinding()]
    param()

    Write-Log -Message "开始采集 [SecurityConfig] 模块..." -Level Info
    $securityResults = @()

    try {
        # ==========================================
        # 1. 采集 Windows 防火墙配置 (Domain, Private, Public)
        # ==========================================
        try {
            $fwProfiles = Get-NetFirewallProfile -ErrorAction Stop
            foreach ($profile in $fwProfiles) {
                $securityResults += [PSCustomObject]@{
                    Type                  = "Config_Firewall"
                    Name                  = $profile.Name
                    Enabled               = [string]$profile.Enabled
                    DefaultInboundAction  = [string]$profile.DefaultInboundAction
                    DefaultOutboundAction = [string]$profile.DefaultOutboundAction
                }
            }
        } catch {
            Write-Log -Message "获取防火墙配置失败。" -Level Debug
        }

        # ==========================================
        # 2. 采集已注册的杀毒软件 (通过 WMI 安全中心接口)
        # ==========================================
        try {
            # 这里的 WMI 命名空间是 Windows 专门用来注册杀软的地方
            $avProducts = Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop
            foreach ($av in $avProducts) {
                $securityResults += [PSCustomObject]@{
                    Type                   = "Config_Antivirus_Product"
                    Name                   = $av.displayName
                    ProductState           = $av.productState
                    PathToSignedProductExe = $av.pathToSignedProductExe
                }
            }
        } catch {
            Write-Log -Message "无法通过 WMI 获取第三方防病毒软件信息 (可能未安装或服务未运行)。" -Level Debug
        }

        # ==========================================
        # 3. 采集 Windows Defender 核心状态
        # ==========================================
        try {
            $defender = Get-MpComputerStatus -ErrorAction Stop
            $securityResults += [PSCustomObject]@{
                Type                      = "Config_Defender"
                Name                      = "Windows Defender"
                AMServiceEnabled          = $defender.AMServiceEnabled
                AntispywareEnabled        = $defender.AntispywareEnabled
                RealTimeProtectionEnabled = $defender.RealTimeProtectionEnabled
                SignatureVersion          = $defender.AntivirusSignatureVersion
            }
        } catch {
            Write-Log -Message "无法获取 Windows Defender 状态 (可能被第三方杀软接管或服务已禁用)。" -Level Debug
        }

        Write-Log -Message "安全配置采集完毕: 共抓取 $($securityResults.Count) 条记录。" -Level Success
        return $securityResults

    } catch {
        Write-Log -Message "采集 SecurityConfig 时发生错误: $($_.Exception.Message)" -Level Error
        return @()
    }
}