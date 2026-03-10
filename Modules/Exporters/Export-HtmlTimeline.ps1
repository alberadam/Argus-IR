function Export-HtmlTimeline {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory=$true)]
        [array]$TimelineData,
        [Parameter(Mandatory=$true)]
        [string]$OutputPath
    )

    Write-Log -Message "开始生成 HTML 战术时间线报表..." -Level Info

    # 极简炫酷的黑客风/蓝队风 CSS 模板
    $htmlHeader = @"
<!DOCTYPE html>
<html>
<head>
    <meta charset='utf-8'>
    <title>Argus-IR 威胁狩猎时间线</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; background-color: #1e1e1e; color: #d4d4d4; padding: 20px; }
        h1 { color: #569cd6; border-bottom: 2px solid #569cd6; padding-bottom: 10px; }
        table { border-collapse: collapse; width: 100%; margin-top: 20px; background-color: #252526; }
        th, td { border: 1px solid #404040; padding: 12px; text-align: left; }
        th { background-color: #333333; color: #4ec9b0; }
        .severity-CRITICAL { color: #f48771; font-weight: bold; }
        .severity-HIGH { color: #ce9178; font-weight: bold; }
        .tactic { color: #c586c0; }
    </style>
</head>
<body>
    <h1>Argus-IR 威胁事件时间线 (Timeline)</h1>
    <p>报告生成时间: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
    <table>
        <tr>
            <th>时间 (Time)</th>
            <th>告警类型 (Alert Type)</th>
            <th>级别 (Severity)</th>
            <th>ATT&CK 战术 (Tactic)</th>
            <th>详情 (Details)</th>
        </tr>
"@

    $htmlBody = ""
    foreach ($event in $TimelineData) {
        $sevClass = "severity-$($event.Severity)"
        $htmlBody += "<tr>"
        $htmlBody += "<td>$($event.Time)</td>"
        $htmlBody += "<td>$($event.AlertType)<br><small>[$($event.Category)]</small></td>"
        $htmlBody += "<td class='$sevClass'>$($event.Severity)</td>"
        $htmlBody += "<td class='tactic'>$($event.Tactic)</td>"
        $htmlBody += "<td>$($event.Details)</td>"
        $htmlBody += "</tr>`n"
    }

    $htmlFooter = @"
    </table>
</body>
</html>
"@

    try {
        $finalHtml = $htmlHeader + $htmlBody + $htmlFooter
        [System.IO.File]::WriteAllText($OutputPath, $finalHtml, [System.Text.Encoding]::UTF8)
        Write-Log -Message "HTML 时间线报表已生成: $OutputPath" -Level Success
    } catch {
        Write-Log -Message "生成 HTML 时间线时发生错误: $($_.Exception.Message)" -Level Error
    }
}