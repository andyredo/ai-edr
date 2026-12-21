rule Sentinel_UPX_Packed_PE_or_ELF
{
    meta:
        description = "UPX packed executable (PE sections UPX0/UPX1 or ELF UPX! marker); packing alone is suspicious in user-writable paths"
        severity = "low"
        mitre = "T1027.002"
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $upx_magic = "UPX!" ascii
        $upx_id = "$Info: This file is packed with the UPX executable packer" ascii
    condition:
        filesize < 50MB and
        ((uint16(0) == 0x5A4D and $upx0 and $upx1) or
         (uint32(0) == 0x464c457f and $upx_magic and #upx_magic >= 2) or
         $upx_id)
}
