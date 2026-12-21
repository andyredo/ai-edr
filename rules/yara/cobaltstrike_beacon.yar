rule Sentinel_CobaltStrike_Beacon_Strings
{
    meta:
        description = "Cobalt Strike beacon configuration and reflective loader strings"
        severity = "critical"
        mitre = "T1071.001"
        reference = "https://www.mandiant.com/resources/blog/defining-cobalt-strike-components"
    strings:
        $s1 = "%s as %s\\%s: %d" ascii
        $s2 = "beacon.dll" ascii
        $s3 = "beacon.x64.dll" ascii
        $s4 = "ReflectiveLoader" ascii
        $s5 = "%02d/%02d/%02d %02d:%02d:%02d" ascii
        $s6 = "could not run command (w/ token) because of its length of %d bytes!" ascii
        $s7 = "IEX (New-Object Net.Webclient).DownloadString('http://127.0.0.1:%u/')" ascii
        $s8 = "\\\\.\\pipe\\msagent_" ascii
        $s9 = "Started service %s on %s" ascii
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464c457f) and
        (3 of ($s*) or ($s4 and 1 of ($s1,$s6,$s7)))
}
