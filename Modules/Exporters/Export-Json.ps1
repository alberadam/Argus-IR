function Export-Json {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        $Data,  # 移除 [PSObject] 强类型约束，以更好地接收数组

        [Parameter(Mandatory=$true)]
        [string]$OutputPath,

        [switch]$Compress
    )

    Write-Log -Message "准备导出 JSON 数据到: $OutputPath" -Level Info

    if ($null -eq $Data -or $Data.Count -eq 0) {
        Write-Log -Message "没有收集到任何数据，跳过 JSON 导出。" -Level Warn
        return
    }

    try {
        # 1. 将内存中的对象转换为 JSON 字符串
        if ($Compress) {
            $jsonString = $Data | ConvertTo-Json -Depth 10 -Compress
        } else {
            $jsonString = $Data | ConvertTo-Json -Depth 10
        }
        
        # 2. [高阶技巧] 强制使用无 BOM 的 UTF-8 编码写入文件
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($OutputPath, $jsonString, $utf8NoBom)
        
        Write-Log -Message "JSON 数据导出成功！文件大小: $((Get-Item $OutputPath).Length / 1KB -as [int]) KB" -Level Success
    }
    catch {
        Write-Log -Message "JSON 导出失败: $($_.Exception.Message)" -Level Error
    }
}