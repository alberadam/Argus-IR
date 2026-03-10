rule Suspicious_Mimikatz_Keyword {
    meta:
        description = "Detects Mimikatz keywords in executable"
        author = "Argus-IR"
        severity = "CRITICAL"
    strings:
        $s1 = "mimikatz" ascii nocase wide
        $s2 = "sekurlsa::logonpasswords" ascii nocase wide
    condition:
        any of them
}
