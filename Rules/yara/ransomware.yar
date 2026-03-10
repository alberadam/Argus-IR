rule Ransomware_WannaCry {
    meta:
        description = "Detects WannaCry Ransomware strings"
        severity = "CRITICAL"
    strings:
        $s1 = "WNcry@2ol7" ascii wide
        $s2 = "tasksche.exe" ascii wide
        $s3 = "msg/m_chinese" ascii wide
        $s4 = "\\\\%s\\IPC$" ascii wide
    condition:
        3 of them
}