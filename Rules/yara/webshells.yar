rule Webshell_JSP_Chopper {
    meta:
        description = "Detects Chopper JSP webshell"
        severity = "CRITICAL"
    strings:
        $s1 = "Test.jsp"
        $s2 = "String Z=EC(request.getParameter("
        $s3 = "Z=new String(Z.getBytes(\"ISO-8859-1\"),\"UTF-8\")"
    condition:
        2 of them
}

rule Webshell_PHP_Generic {
    meta:
        description = "Detects generic PHP malicious functions"
        severity = "HIGH"
    strings:
        $f1 = "eval(base64_decode(" ascii
        $f2 = "system($_GET[" ascii
        $f3 = "passthru($_POST[" ascii
    condition:
        any of them
}