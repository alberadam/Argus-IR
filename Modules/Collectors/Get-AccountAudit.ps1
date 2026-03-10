function Get-AccountAudit {
    [CmdletBinding()]
    param()

    Write-Log -Message "开始采集 [AccountAudit] 模块..." -Level Info
    $accountResults = @()

    try {
        # ==========================================
        # 1. 采集本地系统账户 (Local Users)
        # ==========================================
        # 加上 ErrorAction 防止在不支持该模块的老系统上报错
        $users = Get-LocalUser -ErrorAction SilentlyContinue

        if ($null -ne $users) {
            # 过滤掉被禁用的账户，只将启用的活动账户发给分析引擎
            $activeUsers = $users | Where-Object { $_.Enabled -eq $true }
            foreach ($user in $activeUsers) {
                $accountResults += [PSCustomObject]@{
                    Type             = "Account_User"
                    Name             = $user.Name
                    FullName         = $user.FullName
                    Description      = $user.Description
                    Enabled          = $user.Enabled
                    PasswordRequired = $user.PasswordRequired
                    # 显式格式化时间，防止变为 /Date(...)/
                    LastLogon        = if ($user.LastLogon) { $user.LastLogon.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
                }
            }
        }

        # ==========================================
        # 2. 采集本地管理员组成员 (Local Administrators)
        # ==========================================
        $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction SilentlyContinue
        
        if ($null -ne $admins) {
            foreach ($admin in $admins) {
                $accountResults += [PSCustomObject]@{
                    Type            = "Account_AdminGroup"
                    Name            = $admin.Name
                    ObjectClass     = $admin.ObjectClass
                    PrincipalSource = $admin.PrincipalSource
                    # 对齐字段，保持 JSON 导出时的列一致性
                    FullName         = $null
                    Description      = $null
                    Enabled          = $null
                    PasswordRequired = $null
                    LastLogon        = $null
                }
            }
        }

        Write-Log -Message "账户审计采集完毕: 共抓取 $($accountResults.Count) 条记录。" -Level Success
        return $accountResults

    } catch {
        Write-Log -Message "采集 AccountAudit 时发生错误: $($_.Exception.Message)" -Level Error
        return @() 
    }
}