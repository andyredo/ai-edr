rule Sentinel_Mimikatz_Strings
{
    meta:
        description = "Mimikatz credential dumping tool"
        severity = "critical"
        mitre = "T1003.001"
    strings:
        $a1 = "sekurlsa::logonpasswords" ascii wide nocase
        $a2 = "mimikatz" ascii wide nocase
        $a3 = "gentilkiwi" ascii wide
        $a4 = "Benjamin DELPY" ascii wide
        $a5 = "kuhl_m_" ascii
        $a6 = "lsadump::sam" ascii wide nocase
        $a7 = "privilege::debug" ascii wide nocase
        $a8 = "wdigest.dll" ascii wide
    condition:
        filesize < 10MB and (uint16(0) == 0x5A4D or uint32(0) == 0x464c457f or 1 of ($a1,$a6)) and
        (2 of ($a2,$a3,$a4,$a5) or 2 of ($a1,$a6,$a7) or ($a2 and $a8))
}
