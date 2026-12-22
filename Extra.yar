rule Veyra_ProjectCheats_Static {
  meta:
    confidence = "unverified"
    purpose = "Local static review only"
    source = "D3compiler real7lab 7d15024"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])api\.projectcheats\.com([^a-z0-9_.-]|$)/ ascii wide nocase
    $host1 = /(^|[^a-z0-9_.-])fivem-projectcheats\.com([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_MonsterMenu_Static {
  meta:
    confidence = "unverified"
    purpose = "Local static review only"
    source = "D3compiler real7lab 7d15024"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])monstermenu\.cc([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Macho_Static {
  meta:
    confidence = "unverified"
    purpose = "Local static review only"
    source = "D3compiler real7lab 7d15024"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])machocheats\.com([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Ciapak_Static {
  meta:
    confidence = "unverified"
    purpose = "Local static review only"
    source = "D3compiler real7lab 7d15024"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])fivem\.ciapak\.xyz([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Exent_Static {
  meta:
    confidence = "unverified"
    purpose = "Local static review only"
    source = "D3compiler real7lab 7d15024"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])exent\.cc([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_HX_Static {
  meta:
    confidence = "unverified"
    purpose = "Local static review only"
    source = "D3compiler real7lab 7d15024"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])hxsoftwares\.com([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_GosthExternal_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])gosth\.gg([^a-z0-9_.-]|$)/ ascii wide nocase
    $host1 = /(^|[^a-z0-9_.-])api-three\.pedrin\.cc([^a-z0-9_.-]|$)/ ascii wide nocase
    $host2 = /(^|[^a-z0-9_.-])ovh-01\.pedrin\.cc([^a-z0-9_.-]|$)/ ascii wide nocase
    $host3 = /(^|[^a-z0-9_.-])pedrin\.cc([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_RedClient_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])redengine\.eu([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_TZClient_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])tzproject\.com([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Cheats88_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])api\.88-cheats\.xyz([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Malaia_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])malaia\.cc([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_HXClient_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])api\.hxsoftwares\.com([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_ProjectClient_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])projectcheats\.com([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Blackout_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])api\.blackout\.wtf([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Xenon_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])xenon-solution\.xyz([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Frozer_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])frozer-client\.xyz([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_VentiQ_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])ventiq\.net([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Flyside_Static {
  meta:
    confidence = "unverified"
    source = "D3compiler strings.json 279c8b3c"
  strings:
    $game = /(^|[^a-z0-9_.-])fivem([^a-z0-9_.-]|$)/ ascii wide nocase
    $host0 = /(^|[^a-z0-9_.-])api\.imber\.dev([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
