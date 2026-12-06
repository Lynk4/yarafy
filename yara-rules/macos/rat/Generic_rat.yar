rule OSX_Stealer_ICMacOS_Icarus_2026 {
    meta:
        description = "ICMacOS (Icarus macOS / GlowComa) Go stealer "
        author = "Chandra....."
        date = "2026-12-04"
        sample_sha256 = "d9df05a3fb68d302ecf134a1214b609c6ec0a3fb9122907214afac3908b587f4"
        c2_domain = "escapeai.live"

    strings:
        // Go module and dependency identifiers (present in __go_buildinfo and __gopclntab)
        $mod_icmacos = "github.com/ultra-supara/ICMacOs" ascii
        $mod_keychainbreaker = "github.com/moond4rk/keychainbreaker" ascii

        // Staging and LaunchAgent persistence paths
        $stage_dir = "/tmp/.systemd-private-helper" ascii
        $persist_dir = ".systemd-helper" ascii
        $persist_plist = "com.apple.systemupdater.plist" ascii

        // WebSocket RAT command/status strings and ARM64 "restuck:started" immediate builder
        $rat_restuck_err = "restuck:invalid_password" ascii
        $rat_shell_res = "shell_result:%s" ascii
        $rat_ws_restuck = { 41 AE 8C D2 61 8E AE F2 A1 6E CC F2 61 4D E7 F2 01 00 00 F9 41 67 8E D2 81 2E AC F2 41 8E CE F2 A1 8C EC F2 01 70 00 F8 }

        // CIS geofencing upload gate log ("CIS country detected — upload SKIPPED")
        $cis_skip = { 43 49 53 20 63 6F 75 6E 74 72 79 20 64 65 74 65 63 74 65 64 20 E2 80 94 20 75 70 6C 6F 61 64 20 53 4B 49 50 50 45 44 }

        // Safari TCC probe & Keychain harvesting markers
        $safari_tcc = "SAFARI_TCC_BLOCKED=true" ascii
        $kc_meta = "Keychain metadata dumped (0 prompts): %d bytes" ascii
        $kc_v2 = { 4B 65 79 63 68 61 69 6E 20 76 32 20 28 53 65 63 75 72 65 20 45 6E 63 6C 61 76 65 29 20 E2 80 94 20 6F 66 66 6C 69 6E 65 20 75 6E 6C 6F 63 6B 20 6E 6F 74 20 70 6F 73 73 69 62 6C 65 }

        // C2 endpoints
        $c2_ws = "wss://escapeai.live/ws" ascii
        $c2_upload = "https://escapeai.live/upload" ascii

    condition:
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        ) and
        filesize > 2MB and
        filesize < 40MB and
        (
            (
                $mod_icmacos and
                4 of ($stage_dir, $persist_dir, $persist_plist, $rat_restuck_err, $rat_shell_res, $cis_skip, $safari_tcc, $kc_meta, $kc_v2, $c2_ws, $c2_upload)
            )
            or
            (
                2 of ($stage_dir, $persist_dir, $persist_plist) and
                2 of ($rat_restuck_err, $rat_shell_res, $rat_ws_restuck, $cis_skip) and
                2 of ($safari_tcc, $kc_meta, $kc_v2, $mod_keychainbreaker, $c2_ws, $c2_upload)
            )
        )
}

rule OSX_Dropper_Overlord_DotNet_2026 {
    meta:
        description = "Overlord RAT campaign Stage-1 .NET 10 single-file Mach-O dropper"
        author = "Chandra kant"
        date = "2026-12-06"
        sample_sha256 = "7a2318127cabf28552a8aeed14a8445c8f36fbda5e57d8b122cf6f1c6b51a522"
        embedded_dll_sha256 = "b5f1a21dcd315676a4a9217a40ef830c159121528114c6436e671c2fa5455681"
        c2_domain = "cdn.zoom.com.kg"

    strings:
        // .NET Single-File Bundle runtime signature (apphost __DATA,__data)
        $dotnet_bundle_sig = { 8B 12 02 B9 6A 61 20 38 72 7B 93 02 14 D7 A0 32 13 F5 B9 E6 EF AE 33 18 EE 3B 2D CE 24 B3 6A AE }

        // __ObfRuntime_7D2A91 symbol & raw CIL byte-wise XOR 0x94 decoder (dup; ldind.u1; ldc.i4 0x94; xor; conv.u1; stind.i1)
        $obf_rt = "__ObfRuntime_7D2A91" ascii
        $il_xor94 = { 25 47 20 94 00 00 00 61 D2 52 }

        // XOR 0x94 + Base64 encrypted URL & command blobs stored in #US (UTF-16LE)
        $b64_macarm = "/ODg5Oeuu7v38Pq67vv7+br3+/m6//O79v36u+77+/nZ9ffV5vk=" wide
        $b64_macx64 = "/ODg5Oeuu7v38Pq67vv7+br3+/m6//O79v36u+77+/nZ9ffMoqA=" wide
        $b64_winx64 = "/ODg5Oeuu7v38Pq67vv7+br3+/m6//O79v36u+77+/nMoqA=" wide
        $b64_zoompkg = "/ODg5Oeuu7vu+/v5uuHnu/f4/fH64LujuqW6pLqsp6SioLvu+/v54efd+ufg9fj48ebS4fj4uuT/86v15vf8wO3k8an15vmioA==" wide
        $b64_bash = "u/b9+rv29ef8" wide

        // Unobfuscated staging/execution literals stored in #US (UTF-16LE)
        $us_nohup = "-c \"nohup '" wide
        $us_devnull = "' > /dev/null 2>&1 &\"" wide
        $us_chmod = "chmod" wide
        $us_mp_local = "Add-MpPreference -ExclusionPath \"$env:LOCALAPPDATA\\" wide
        $us_ps_bypass = "-NoProfile -ExecutionPolicy Bypass -Command \"" wide
        $us_pkg = "_1.pkg" wide
        $us_exe = "_1.exe" wide

        // Fallback plaintext C2 markers if obfuscator is removed in a variant
        $url_plain_arm = "cdn.zoom.com.kg/bin/zoomMacArm" ascii wide
        $url_plain_x64 = "cdn.zoom.com.kg/bin/zoomMacX64" ascii wide
        $url_plain_win = "cdn.zoom.com.kg/bin/zoomX64" ascii wide

    condition:
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        ) and
        filesize > 5MB and
        filesize < 40MB and
        $dotnet_bundle_sig and
        (
            (
                1 of ($obf_rt, $il_xor94, $b64_macarm, $b64_macx64, $b64_winx64) and
                3 of ($b64_zoompkg, $b64_bash, $us_nohup, $us_devnull, $us_chmod, $us_mp_local, $us_ps_bypass, $us_pkg, $us_exe)
            )
            or
            (
                1 of ($url_plain_arm, $url_plain_x64, $url_plain_win) and
                2 of ($us_nohup, $us_devnull, $us_chmod, $us_mp_local, $us_ps_bypass, $us_pkg, $us_exe)
            )
        )
}
