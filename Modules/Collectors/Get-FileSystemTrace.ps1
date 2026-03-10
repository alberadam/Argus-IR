function Get-FileSystemTrace {
    [CmdletBinding()]
    param(
        # 默认只扫描最近 3 天内的临时文件夹高危变动
        [int]$DaysPast = 3
    )

    Write-Log -Message "开始采集 [FileSystemTrace] 模块..." -Level Info
    $fsResults = @()

    try {
        $limitDate = (Get-Date).AddDays(-$DaysPast)

        # ==========================================
        # 1. 采集“最近访问的文件”痕迹 (Recent LNKs)
        # ==========================================
        try {
            $recentPath = Join-Path -Path $env:APPDATA -ChildPath "Microsoft\Windows\Recent"
            if (Test-Path -Path $recentPath) {
                # 只取最近访问的前 20 个，防止数据量过大
                $recentFiles = Get-ChildItem -Path $recentPath -Filter "*.lnk" -File -ErrorAction SilentlyContinue | 
                               Sort-Object LastWriteTime -Descending | 
                               Select-Object -First 20

                foreach ($file in $recentFiles) {
                    $fsResults += [PSCustomObject]@{
                        Type         = "FileTrace_Recent"
                        FileName     = $file.Name
                        Directory    = $file.DirectoryName
                        Extension    = $file.Extension
                        SizeKB       = [math]::Round($file.Length / 1KB, 2)
                        CreationTime = if ($file.CreationTime) { $file.CreationTime.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
                        LastWriteTime= if ($file.LastWriteTime) { $file.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
                    }
                }
            }
        } catch {
            Write-Log -Message "获取 Recent 目录痕迹失败。" -Level Debug
        }

        # ==========================================
        # 2. 采集 Temp 目录近期的高危可执行文件
        # ==========================================
        try {
            # 定义需要重点监控的目录
            $tempPaths = @($env:TEMP, "C:\Windows\Temp")
            # 定义高危后缀名
            $suspiciousExts = @(".exe", ".dll", ".ps1", ".bat", ".vbs", ".cmd")

            foreach ($path in $tempPaths) {
                if (Test-Path -Path $path) {
                    # 查找过去 N 天内创建或修改的高危文件
                    $suspiciousFiles = Get-ChildItem -Path $path -File -Recurse -ErrorAction SilentlyContinue | 
                                       Where-Object { 
                                           $_.Extension -in $suspiciousExts -and 
                                           ($_.CreationTime -ge $limitDate -or $_.LastWriteTime -ge $limitDate) 
                                       }

                    foreach ($file in $suspiciousFiles) {
                        $fsResults += [PSCustomObject]@{
                            Type         = "FileTrace_SuspiciousTemp"
                            FileName     = $file.Name
                            Directory    = $file.DirectoryName
                            Extension    = $file.Extension
                            SizeKB       = [math]::Round($file.Length / 1KB, 2)
                            CreationTime = if ($file.CreationTime) { $file.CreationTime.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
                            LastWriteTime= if ($file.LastWriteTime) { $file.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss") } else { $null }
                        }
                    }
                }
            }
        } catch {
            Write-Log -Message "获取 Temp 目录高危文件失败。" -Level Debug
        }

        Write-Log -Message "文件痕迹采集完毕: 共抓取 $($fsResults.Count) 条高价值记录。" -Level Success
        return $fsResults

    } catch {
        Write-Log -Message "采集 FileSystemTrace 时发生错误: $($_.Exception.Message)" -Level Error
        return @()
    }
}