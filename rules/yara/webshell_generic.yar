rule Sentinel_Webshell_PHP_Generic
{
    meta:
        description = "PHP script evaluating request-controlled input"
        severity = "high"
        mitre = "T1505.003"
    strings:
        $php = "<?php" nocase
        $e1 = /(eval|assert|system|passthru|shell_exec|exec|popen|proc_open)\s*\(\s*(base64_decode\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE)/ nocase
        $e2 = /\$\{?\s*_(GET|POST|REQUEST)\s*\[[^\]]+\]\s*\}?\s*\(\s*\$_(GET|POST|REQUEST)/ nocase
        $o1 = "gzinflate(base64_decode(" nocase
        $o2 = "str_rot13(" nocase
    condition:
        filesize < 500KB and $php and (any of ($e1,$e2) or 2 of ($o*))
}

rule Sentinel_Webshell_ASPX_JSP_Generic
{
    meta:
        description = "ASP.NET or JSP page executing request-controlled commands"
        severity = "high"
        mitre = "T1505.003"
    strings:
        $a1 = "Request.Item[" nocase
        $a2 = "Request[\"" nocase
        $a3 = "Process.Start" nocase
        $a4 = "cmd.exe" nocase
        $a5 = "eval(Request" nocase
        $j1 = "Runtime.getRuntime().exec(" nocase
        $j2 = "request.getParameter(" nocase
    condition:
        filesize < 300KB and ((2 of ($a1,$a2,$a5) and 1 of ($a3,$a4)) or ($j1 and $j2))
}
