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
