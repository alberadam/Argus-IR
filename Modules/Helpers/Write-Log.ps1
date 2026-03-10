function Write-Log {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)]
        [string]$Message,

        # 使用 ValidateSet 限制输入范围
        [ValidateSet('Info', 'Success', 'Warn', 'Error', 'Debug')]
        [string]$Level = 'Info'
    )

    # 1. 获取当前时间戳
    $timeStamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    
    # 2. 格式化 Level，使其固定占 7 个字符宽度，保证输出对齐
    $formattedLevel = "[$Level]".PadRight(9)

    # 3. 根据 Level 选择颜色
    switch ($Level) {
        'Info'    { Write-Host "[$timeStamp] $formattedLevel $Message" -ForegroundColor White }
        'Success' { Write-Host "[$timeStamp] $formattedLevel $Message" -ForegroundColor Green }
        'Warn'    { Write-Host "[$timeStamp] $formattedLevel $Message" -ForegroundColor Yellow }
        'Error'   { Write-Host "[$timeStamp] $formattedLevel $Message" -ForegroundColor Red }
        'Debug'   { Write-Host "[$timeStamp] $formattedLevel $Message" -ForegroundColor Gray }
    }
}