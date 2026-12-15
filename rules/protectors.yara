// Conservative protector fingerprints. ASCII only: yara-x rejects non-ASCII sources.
// These are evidence, not a verdict: a hit must be corroborated by PE structure.
//
// VMP: section names from DIE db/PE/VMProtect.2.sg, godaddy/yara-rules,
//      and ditekSHen/detection. Entry stubs from Unprotect's VMProtect rules.
// TVM: .tvm0 section and the !mdb=...!seed= marker from DIE
//      db/PE/protector_Tencent_VM.2.sg.

import "pe"
import "math"

rule XA_Protector_VMP
{
    meta:
        description = "VMProtect VM section"
        family = "vmp"
        source = "DIE VMProtect.2.sg; godaddy/yara-rules packers/vmprotect.yara"
    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name startswith ".vmp0" or
            pe.sections[i].name startswith ".vmp1" or
            pe.sections[i].name startswith ".vmp2" or
            pe.sections[i].name startswith ".vmp3"
        )
}

rule XA_Protector_VMP_Entry
{
    meta:
        description = "VMProtect-like stub at the entry point"
        family = "vmp"
        source = "Unprotect.org VMProtect YARA rules; DIE VMProtect.2.sg"
    strings:
        $s1 = { 68 ?? ?? ?? ?? E9 }
        $s2 = { 68 ?? ?? ?? ?? E8 }
        $s3 = { 9C E9 }
        $s4 = { 9C FF }
        $s5 = { 9C 60 68 00 00 00 00 }
    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name startswith ".vmp0" or
            pe.sections[i].name startswith ".vmp1" or
            pe.sections[i].name startswith ".vmp2" or
            pe.sections[i].name startswith ".vmp3"
        ) and
        for any of ($s*) : ( $ at pe.entry_point )
}

rule XA_Protector_VMP_Encrypted
{
    meta:
        description = "High-entropy VMProtect section"
        family = "vmp"
        source = "DIE VMProtect.2.sg entropy heuristic"
    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1) : (
            (pe.sections[i].name startswith ".vmp0" or
             pe.sections[i].name startswith ".vmp1" or
             pe.sections[i].name startswith ".vmp2" or
             pe.sections[i].name startswith ".vmp3") and
            pe.sections[i].raw_data_size >= 4096 and
            math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) >= 7.5
        )
}

rule XA_Protector_VMP_Stripped
{
    meta:
        description = "High-entropy anonymous entry section (stripped VMProtect suspect)"
        family = "vmp"
        source = "vmp-version-detector unnamed high-entropy exec section; VMPStatic 3.10+ heuristic"
    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name == "" and
            pe.sections[i].raw_data_size >= 4096 and
            (pe.sections[i].characteristics & 0x20000000) != 0 and
            math.entropy(pe.sections[i].raw_data_offset, pe.sections[i].raw_data_size) >= 7.4 and
            pe.entry_point >= pe.sections[i].raw_data_offset and
            pe.entry_point < pe.sections[i].raw_data_offset + pe.sections[i].raw_data_size
        )
}

rule XA_Protector_Themida
{
    meta:
        description = "Themida/WinLicense section names"
        family = "themida"
    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name startswith ".themida" or
            pe.sections[i].name startswith ".winlice"
        )
}

rule XA_Protector_Themida_String
{
    meta:
        description = "Themida/WinLicense marker string"
        family = "themida"
    strings:
        $s1 = "Themida" ascii
        $s2 = "WinLicense" ascii
    condition:
        pe.is_pe and any of ($s*)
}

rule XA_Protector_TVM
{
    meta:
        description = "Tencent TVM section"
        family = "tvm"
        source = "DIE protector_Tencent_VM.2.sg"
    condition:
        pe.is_pe and
        for any i in (0..pe.number_of_sections - 1) : (
            pe.sections[i].name startswith ".tvm0"
        )
}

rule XA_Protector_TVM_Marker
{
    meta:
        description = "Tencent TVM bytecode marker (section-name independent)"
        family = "tvm"
        source = "DIE protector_Tencent_VM.2.sg"
    strings:
        $m = { 21 6D 64 62 3D [16] 21 73 65 65 64 3D }
    condition:
        pe.is_pe and any of ($m)
}

rule XA_Protector_UPX
{
    meta:
        description = "UPX packed executable"
        family = "upx"
    strings:
        $s1 = "UPX0" ascii
        $s2 = "UPX1" ascii
        $s3 = "UPX!" ascii
    condition:
        pe.is_pe and any of ($s*)
}
