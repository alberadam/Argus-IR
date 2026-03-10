function Export-CsvReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$Data,

        [Parameter(Mandatory=$true)]
        [string]$OutputDirectory
    )

    Write-Log -Message "开始生成 CSV 分类报表..." -Level Info

    try {
        # 如果目录不存在则自动创建
        if (-not (Test-Path -Path $OutputDirectory)) {
            $null = New-Item -ItemType Directory -Path $OutputDirectory -Force
        }

        # 核心：按数据的 Type 属性进行分组，避免不同结构的列冲突
        $groupedData = $Data | Group-Object -Property Type

        foreach ($group in $groupedData) {
            $typeName = $group.Name
            # 过滤掉可能导致文件名非法的字符
            $safeTypeName = $typeName -replace '[\\/:*?"<>|]', '_'
            $csvPath = Join-Path -Path $OutputDirectory -ChildPath "${safeTypeName}.csv"

            # 导出 CSV (必须加上 -NoTypeInformation，指定 UTF8 防止中文乱码)
            $group.Group | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8 -Force
        }

        Write-Log -Message "CSV 报表导出完毕: 成功在目录 $OutputDirectory 下生成 $($groupedData.Count) 个分类文件。" -Level Success

    } catch {
        Write-Log -Message "导出 CSV 时发生错误: $($_.Exception.Message)" -Level Error
    }
}