rule Sentinel_PowerShell_Empire_Stager
{
    meta:
        description = "PowerShell Empire launcher/stager patterns"
        severity = "high"
        mitre = "T1059.001"
    strings:
        $l1 = "System.Net.WebClient" ascii wide nocase
        $l2 = "FromBase64String" ascii wide nocase
        $l3 = "-join[Char[]]" ascii wide nocase
        $l4 = "$wc.Headers.Add('User-Agent'" ascii wide nocase
        $l5 = "$wc.Proxy=[System.Net.WebRequest]::DefaultWebProxy" ascii wide nocase
        $l6 = "$wc.Proxy.Credentials=[System.Net.CredentialCache]::DefaultNetworkCredentials" ascii wide nocase
        $l7 = "/login/process.php" ascii wide
        $l8 = "powershell -noP -sta -w 1 -enc" ascii wide nocase
        $k1 = "$K=[System.Text.Encoding]::ASCII.GetBytes(" ascii wide nocase
        $k2 = "-bxor $K[$_%$K.Count]" ascii wide nocase
    condition:
        filesize < 1MB and (($k1 and $k2) or $l8 or 3 of ($l1,$l2,$l3,$l4,$l5,$l6,$l7))
}
