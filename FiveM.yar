rule Veyra_FiveM_Eulen_Context {
  meta:
    confidence = "low"
    purpose = "manual review only"
  strings:
    $game = "FiveM" ascii wide nocase
    $brand = "EulenCheats" ascii wide nocase
    $alternate = "Eulen Cheats" ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and $game and ($brand or $alternate)
}
rule Veyra_FiveM_Ghost_Context {
  meta:
    confidence = "low"
    purpose = "manual review only"
  strings:
    $game = "FiveM" ascii wide nocase
    $brand = "Ghost Cheats" ascii wide nocase
    $alternate = "GhostCheats" ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and $game and ($brand or $alternate)
}
rule Veyra_RedEngine_Static {
  meta:
    confidence = "unverified"
    purpose = "Static PE file context only, no network requests"
  strings:
    $game = "FiveM" ascii wide nocase fullword
    $host0 = /(^|[^a-z0-9_.-])auth\.redengine\.eu([^a-z0-9_.-]|$)/ ascii wide nocase
    $host1 = /(^|[^a-z0-9_.-])wsauth\.redengine\.eu([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_TZProject_Static {
  meta:
    confidence = "unverified"
    purpose = "Static PE file context only, no network requests"
  strings:
    $game = "FiveM" ascii wide nocase fullword
    $host0 = /(^|[^a-z0-9_.-])api\.tzproject\.com([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Skript_Static {
  meta:
    confidence = "unverified"
    purpose = "Static PE file context only, no network requests"
  strings:
    $game = "FiveM" ascii wide nocase fullword
    $host0 = /(^|[^a-z0-9_.-])skript\.gg([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Susano_Static {
  meta:
    confidence = "unverified"
    purpose = "Static PE file context only, no network requests"
  strings:
    $game = "FiveM" ascii wide nocase fullword
    $host0 = /(^|[^a-z0-9_.-])susano\.re([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Gosth_Static {
  meta:
    confidence = "unverified"
    purpose = "Static PE file context only, no network requests"
  strings:
    $game = "FiveM" ascii wide nocase fullword
    $host0 = /(^|[^a-z0-9_.-])cdn\.gosth\.ltd([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
rule Veyra_Ghost_Static {
  meta:
    confidence = "unverified"
    purpose = "Static PE file context only, no network requests"
  strings:
    $game = "FiveM" ascii wide nocase fullword
    $host0 = /(^|[^a-z0-9_.-])ghostesportpanel\.com([^a-z0-9_.-]|$)/ ascii wide nocase
  condition:
    uint16(0) == 0x5a4d and uint32(uint32(0x3c)) == 0x4550 and $game and any of ($host*)
}
