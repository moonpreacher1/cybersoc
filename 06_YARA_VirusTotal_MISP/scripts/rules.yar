
import "pe"
import "math"
import "hash"

rule PE_4b95703f
{
    meta:
        finding = "UPX packed Process Explorer"

    strings:
        $ep = { 60 BE 00 30 5E 00 8D BE 00 E0 E1 FF 57 }
        $s1 = "Process Explorer" wide
        $s2 = "Procexp.exe" wide

    condition:
        pe.is_pe and
        $ep at pe.entry_point and
        all of ($s*) and
        pe.number_of_resources > 0 and
        math.entropy(
            pe.sections[1].raw_data_offset,
            pe.sections[1].raw_data_size
        ) > 7.8 and
        hash.sha256(0, filesize) == "4b95703f5badac5f5dc801c24829979c61d122a35c3633164c648fc6a2196ed1"
}

rule PE_06d75de3
{
    meta:
        finding = "Delphi executable with Word ClX strings"

    strings:
        $ep = { 55 8B EC 83 C4 F0 B8 D8 56 48 00 }
        $s1 = "Microsoft Word ClX" wide
        $s2 = "MIXEd 1.17b" wide

    condition:
        pe.is_pe and
        $ep at pe.entry_point and
        all of ($s*) and
        pe.number_of_resources > 0 and
        math.entropy(
            pe.sections[0].raw_data_offset,
            pe.sections[0].raw_data_size
        ) > 6.5 and
        hash.sha256(0, filesize) == "06d75de3031e1429046bb404d0127f91737fae6178bc43bc06f7428a65c85572"
}

rule PE_8a9f45e8
{
    meta:
        finding = "7-Zip SFX archive version 1.6.0"

    strings:
        $ep = { 55 8B EC 6A FF 68 A8 F8 41 00 68 40 BC 41 00 }
        $s1 = "RunProgram" wide
        $s2 = "AutoInstall" wide
        $s3 = "7-Zip SFX" wide

    condition:
        pe.is_pe and
        $ep at pe.entry_point and
        all of ($s*) and
        pe.number_of_resources == 7 and
        math.entropy(
            pe.sections[0].raw_data_offset,
            pe.sections[0].raw_data_size
        ) > 6.6 and
        hash.sha256(0, filesize) == "8a9f45e819513fd02aa0521aea3a0d85490c91523227b130d7ff08d12b8820ae"
}

rule PE_39acb5c8
{
    meta:
        finding = "GandCrab ransomware indicators"

    strings:
        $ep = { 55 8B EC 83 EC 0C C7 45 F4 01 00 00 00 }
        $s1 = "GandCrab!" wide
        $s2 = "ransom_id" wide
        $s3 = "GDCB-DECRYPT.txt" wide

    condition:
        pe.is_pe and
        $ep at pe.entry_point and
        all of ($s*) and
        pe.number_of_resources == 1 and
        pe.resources[0].type == pe.RESOURCE_TYPE_MANIFEST and
        math.entropy(
            pe.sections[0].raw_data_offset,
            pe.sections[0].raw_data_size
        ) > 6.3 and
        hash.sha256(0, filesize) == "39acb5c8b637ee052d11be59fb7467dbea40a9e542f1e74acd5a39a4ce1b762f"
}

rule PE_74cb6c1c
{
    meta:
        finding = "7-Zip SFX archive version 1.6.2"

    strings:
        $ep = { 55 8B EC 6A FF 68 C8 F8 41 00 68 50 BB 41 00 }
        $s1 = "AutoInstall" wide
        $s2 = "ExecuteFile" wide
        $s3 = "7-Zip SFX" wide

    condition:
        pe.is_pe and
        $ep at pe.entry_point and
        all of ($s*) and
        pe.number_of_resources == 7 and
        math.entropy(
            pe.sections[0].raw_data_offset,
            pe.sections[0].raw_data_size
        ) > 6.6 and
        hash.sha256(0, filesize) == "74cb6c1c644972298471bff286c310e48f6b35c88b5908dbddfa163c85debdee"
}

rule PE_d644f835
{
    meta:
        finding = "VBScript and Windows persistence indicators"

    strings:
        $ep = { E8 B1 04 00 00 E9 8E FE FF FF 55 8B EC }
        $s1 = "install.vbs" wide
        $s2 = "update.vbs" wide
        $s3 = "svchost.exe" wide

    condition:
        pe.is_pe and
        $ep at pe.entry_point and
        all of ($s*) and
        pe.number_of_resources == 6 and
        math.entropy(
            pe.sections[0].raw_data_offset,
            pe.sections[0].raw_data_size
        ) > 6.5 and
        hash.sha256(0, filesize) == "d644f8356cc54bb928cf575f55cda3fc3b9b79b18f2b650e4a9f0780bbf2af64"
}
