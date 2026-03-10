function Test-AdminPrivilege {
    [CmdletBinding()]
    param() # 显式声明无参数，配合 CmdletBinding 使用更规范

    # 获取当前 Windows 身份
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    # 创建安全主体对象
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    
    # 检查该主体是否属于内置的 Administrator 角色
    $isAdmin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    
    return $isAdmin 
}