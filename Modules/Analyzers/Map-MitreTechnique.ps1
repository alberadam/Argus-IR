function Map-MitreTechnique {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$AlertData
    )

    Write-Log -Message "开始执行 [Map-MitreTechnique] 战术映射模块..." -Level Info
    
    if ($AlertData.Count -eq 0) {
        Write-Log -Message "当前没有告警数据需要映射。" -Level Debug
        return @()
    }

    # ==========================================
    # 建立 MITRE ATT&CK 知识库字典 (Hashtable)
    # 键 (Key): 我们的告警类型 或 规则名称
    # 值 (Value): 对应的战术和技术描述
    # ==========================================
    $mitreMapping = @{
        "新增持久化" = @{
            Tactic    = "TA0003 - Persistence (持久化)"
            Technique = "T1547.001 - Registry Run Keys / Startup Folder"
        }
        "IOC命中: Suspicious_PowerShell" = @{
            Tactic    = "TA0002 - Execution (执行)"
            Technique = "T1059.001 - PowerShell"
        }
        "IOC命中: CryptoMiner_Command" = @{
            Tactic    = "TA0040 - Impact (影响)"
            Technique = "T1496 - Resource Hijacking (资源劫持)"
        }
        "IOC命中: Known_Malicious_IP" = @{
            Tactic    = "TA0011 - Command and Control (命令与控制)"
            Technique = "T1071.001 - Web Protocols"
        }
        # --- 新增的战术映射 ---
        "IOC命中: Suspicious_Account_Guest" = @{
            Tactic    = "TA0003 - Persistence (持久化)"
            Technique = "T1078 - Valid Accounts (有效账户)"
        }
        "IOC命中: Security_Event_Log_Cleared" = @{
            Tactic    = "TA0005 - Defense Evasion (防御规避)"
            Technique = "T1070.001 - Clear Windows Event Logs (清除事件日志)"
        }
        "IOC命中: Defender_RealTime_Disabled" = @{
            Tactic    = "TA0005 - Defense Evasion (防御规避)"
            Technique = "T1562.001 - Disable or Modify Tools (禁用或修改安全工具)"
        }
        "IOC命中: Suspicious_Temp_Script" = @{
            Tactic    = "TA0002 - Execution (执行)"
            Technique = "T1059 - Command and Scripting Interpreter (命令与脚本解释器)"
        }
        # --- 新增的高阶实战战术映射 ---
        "IOC命中: Suspicious_PS_Download" = @{
            Tactic    = "TA0002 - Execution (执行)"
            Technique = "T1059.001 - PowerShell"
        }
        "IOC命中: Ransomware_ShadowCopy_Delete" = @{
            Tactic    = "TA0040 - Impact (影响)"
            Technique = "T1490 - Inhibit System Recovery (破坏系统恢复)"
        }
        "IOC命中: Suspicious_Certutil_Download" = @{
            Tactic    = "TA0011 - Command and Control (命令与控制)"
            Technique = "T1105 - Ingress Tool Transfer (工具传入转移)"
        }
        "IOC命中: Suspicious_WMI_LateralMovement" = @{
            Tactic    = "TA0008 - Lateral Movement (横向移动)"
            Technique = "T1047 - Windows Management Instrumentation"
        }
        "IOC命中: Suspicious_RDP_Tunneling" = @{
            Tactic    = "TA0011 - Command and Control (命令与控制)"
            Technique = "T1572 - Protocol Tunneling (协议隧道)"
        }
    }

    $enrichedAlerts = @()
    $mapCount = 0

    try {
        foreach ($alert in $AlertData) {
            # 复制原告警对象，准备进行扩展
            $enrichedAlert = $alert | Select-Object *
            $alertType = $alert.Alert_Type

            # 默认填充未知
            $tactic = "Unknown"
            $technique = "Unknown"

            # ==========================================
            # 你的实战挑战：编写字典匹配逻辑
            # ==========================================
            # 提示：检查 $mitreMapping 字典的键 (Keys) 中是否包含当前的 $alertType
            # 如果包含，就把字典里对应的 Tactic 和 Technique 提取出来，赋值给上面的变量。
            if ($mitreMapping.ContainsKey($alertType)) {
                $tactic = $mitreMapping[$alertType].tactic
                $technique = $mitreMapping[$alertType].technique
            }
            # ---> 请在这里写下你的字典匹配逻辑 <---
            

            # 为告警打上高大上的 ATT&CK 标签
            $enrichedAlert | Add-Member -MemberType NoteProperty -Name "MITRE_Tactic" -Value $tactic -Force
            $enrichedAlert | Add-Member -MemberType NoteProperty -Name "MITRE_Technique" -Value $technique -Force

            if ($tactic -ne "Unknown") { $mapCount++ }
            $enrichedAlerts += $enrichedAlert
        }

        Write-Log -Message "ATT&CK 战术映射完毕: 成功为 $mapCount 条告警打上战术标签！" -Level Success
        return $enrichedAlerts

    } catch {
        Write-Log -Message "战术映射发生错误: $($_.Exception.Message)" -Level Error
        return $AlertData # 如果报错，至少把原数据退回去，防止告警丢失
    }
}