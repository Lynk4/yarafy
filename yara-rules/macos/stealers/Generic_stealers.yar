rule osx_stealer_icmacos {
    meta:
        description = "ICMacOs Apple Silicon stealer across multiple campaign domains"
        author = "Chandra Kant Bauri"
        date = "2026-11-14"
        platform = "macOS"
        family = "ICMacOs"
        sample = "d9df05a3fb68d302ecf134a1214b609c6ec0a3fb9122907214afac3908b587f4"

    strings:
        // Author and module anchors
        $author_mod       = "github.com/ultra-supara/ICMacOs" ascii
        $author_tg        = "https://t.me/ICMACOS" ascii
        $author_forum     = "https://forum.exploit.in/topic/291615/" ascii

        // Staging and persistence markers
        $op_plist         = "com.apple.systemupdater.plist" ascii
        $op_pdir          = ".systemd-helper" ascii
        $op_stage         = "/tmp/.systemd-private-helper" ascii
        $op_zip           = "organized.zip" ascii
        $op_log           = "/tmp/.cache-update.log" ascii

        // Evasion and operational indicators
        $op_tcc           = "Safari: TCC BLOCKED" ascii
        $op_cis           = "CIS country detected" ascii
        $op_pwd           = "Restuck: invalid password" ascii
        $op_shell         = "Command timeout (30s)" ascii
        $op_keychain      = "moond4rk/keychainbreaker" ascii

        // Cloud and developer secret harvesting
        $op_dev_start     = "collectDevSecrets START" ascii
        $op_dev_env       = "DevSecrets: %d env files collected" ascii
        $op_gcloud        = "gcloud_credentials.json" ascii

        // Messaging and communication theft
        $op_msg_wa        = "group.net.whatsapp.WhatsApp.shared" ascii
        $op_msg_im        = "Messages: dir not found, skip" ascii
        $op_msg_tg        = "Telegram: tdata copied" ascii
        $op_msg_dc        = "Discord leveldb: %s copied" ascii

        // Cryptocurrency wallets and file harvesting
        $op_wallets       = "Wallets: %d collected" ascii
        $op_exodus        = "Exodus: collection done" ascii
        $op_grabber       = "Filegrabber" ascii

    condition:
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe) and
        
        // file size envelope (Go compiled stealer cluster is ~14.8 MB)
        (filesize > 5MB and filesize < 35MB) and
        
        // Either author identity matches, OR at least 4 operational markers co-occur
        (
            1 of ($author*) or
            4 of ($op_*)
        )
}

rule OSX_Stealer_AMOS_Generic_2026 {
    meta:
        Author = "Chandra Kant Bauri"
        description = "Atomic macOS Stealer (AMOS)"
        date = "2026-08-20"
        sample = "5277bb0dd553d54d81dbd8a12d4634f9"
        malware_family = "Atomic Stealer / AMOS"
        os = "macos"

    strings:
        // Layer 1: C++ Symbols for serialized build config
        $sym_1 = "build_info_t" ascii
        $sym_2 = "serialized_build_info_t" ascii
        $sym_3 = "_g_serialized_build_info" ascii

        // Layer 2: AMOS Persistence & Artifact Names
        $persist_1 = "com.hlpr.agent" ascii
        $persist_2 = ".hlpr" ascii
        $persist_3 = ".agnt" ascii

        // Layer 3: AMOS C2 Endpoints and Upload Form Fields
        $c2_api_1 = "/api/reports/upload" ascii
        $c2_api_2 = "/api/download/app-bundle" ascii
        $c2_api_3 = "/api/agent/download" ascii
        $c2_field_1 = "report_file=@" ascii
        $c2_field_2 = "build_tag=" ascii

        // Layer 4: Characteristic AMOS Command Lines & TTP Sequences
        $cmd_1 = "SPSoftwareDataType SPHardwareDataType SPDisplaysDataType" ascii
        $cmd_2 = "ditto -c -k --sequesterRsrc" ascii
        $cmd_3 = "security find-generic-password" ascii
        $cmd_4 = "dscl . -authonly" ascii
        $cmd_5 = "com.apple.notificationcenterui doNotDisturb" ascii

        // Layer 5: Bytecode Signatures (ARM64)
        // Rolling-ROR Decryption Loop: bfxil, ldrb, add, ldrb, eor, strb, ror x9, x9, #1
        $op_arm64_dec = { 4b 09 40 b3 6b 01 40 39 [2-6] 8d 41 40 39 ab 01 0b 4a 8b 41 00 39 29 05 c9 93 }

        // Stack-string 32-byte XOR key loader sequences:
        // mov wX, #0x5b22 ; movk wX, #0xf39f, lsl #16 (0xf39f5b22)
        $op_key_load_1 = { 4? 64 8b 52 e? 73 be 72 }
        // mov wX, #0x60cd ; movk wX, #0x5929, lsl #16 (0x592960cd)
        $op_key_load_2 = { a? 19 8c 52 2? 25 ab 72 }

    condition:
        // Mach-O 64-bit, 32-bit, or Universal/FAT binary headers
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xfeedface or 
         uint32(0) == 0xbebafeca or uint32(0) == 0xcafebabe) and (
            // Symbol indicators + at least one behavioral artifact
            (2 of ($sym_*) and (1 of ($c2_*) or 1 of ($cmd_*) or 1 of ($persist_*) or $op_arm64_dec or 1 of ($op_key_load_*))) or
            
            // C2 endpoints + Recon / Persistence commands / Form fields
            (1 of ($c2_api_*) and (1 of ($cmd_*) or 1 of ($persist_*) or 1 of ($c2_field_*))) or
            
            // Decryption loop + any AMOS artifact / symbol / key loader
            ($op_arm64_dec and (1 of ($sym_*) or 1 of ($c2_*) or 1 of ($cmd_*) or 1 of ($persist_*) or 1 of ($op_key_load_*))) or
            
            // High density of stack string key loader opcodes (for stripped/packed variants)
            (#op_key_load_1 > 3 and #op_key_load_2 > 3) or
            
            // High density of characteristic TTP commands
            (3 of ($cmd_*) and 2 of ($persist_*))
        )
}

rule OSX_Stealer_MacSync_2026 {
    meta:
        description = "signed 2026 MacSync (DevUpdateSuite) signed Stage-1 Swift loader binaries"
        author = "Chandra Kant Bauri"
        date = "2026-11-27"
        hash_fat = "173ff5ede7c28163ceaa9440de8a02cef26295f8be06b6b0f90b0a4284471bc2"
        hash_arm64 = "73d6c7030430ba95cd6bdc7632411f864d51ffdf9517333722effe689e838ff7"
        malware_family = "MacSync / Mac.c"

    strings:
        // Developer ID code signing metadata
        $id = "net.devupdatesuite.helper" ascii
        $team = "FXLRBULWJ6" ascii

        // Network and staging behavioral cluster
        $c2 = "obsidiangate.space/curl/" ascii
        $ua = "DevUpdateSuite/1.0 (macOS)" ascii
        $base = "/Library/Application Support/DevUpdateSuite" ascii
        $log = "/Library/Logs/DevUpdateSuite.log" ascii
        $tmp = "/tmp/devupdatesuite" ascii
        $quar = "com.apple.quarantine" ascii

        // ARM64 shebang ('!') check followed by inline "/bin/zsh" construction (0x1000062bc..0x1000062d0)
        // cmp w25, #0x21; b.ne ...; mov x0, #0x622f; movk x0, #0x6e69, lsl #16; movk x0, #0x7a2f, lsl #32; movk x0, #0x6873, lsl #48
        $arm64_shebang_zsh = { 3F 87 00 71 ?? ?? ?? 54 E0 45 8C D2 20 CD AD F2 E0 45 CF F2 60 0E ED F2 }

        // ARM64 inline "FXLRBULWJ6" Team ID register construction (0x10000340c..0x10000341c)
        $arm64_team_imm = { C8 08 8B D2 88 49 AA F2 48 A8 CA F2 88 E9 EA F2 49 C9 86 D2 }

    condition:
        // Mach-O headers (FAT Universal or thin 64-bit)
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        )
        and filesize > 50KB and filesize < 10MB
        and (
            ($c2 and $quar) or
            ($id and $team and $quar) or
            (3 of ($ua, $c2, $base, $log, $tmp) and $quar) or
            ($arm64_shebang_zsh and $quar and 2 of ($ua, $c2, $base, $log, $tmp)) or
            $arm64_team_imm
        )
}

rule OSX_Dropper_ContagiousInterview_PKG_Postinstall_2026 {
    meta:
        description = "Contagious "
        author = "Chandra Kant Bauri"
        date = "2026-11-29"
        hash_pkg = "3a7fedfeb42f13b2c368c195ec83b8e8c952df7fd506133210868f3eeb06b51d"
        hash_script = "167133d3bfacc56d1e55220bb38edf95d4fff78ba3d30360a94174246f108da5"
        malware_family = "Contagious Interview (BeaverTail / OtterCookie)"

    strings:
        $uid_check = "[ \"$(id -u)\" -eq 0 ] && [ -n \"$consoleuser\" ]" ascii
        $xattr_quar = "xattr -d com.apple.quarantine" ascii
        $extra_pre = "TheUnarchiverExtra/preinstall" ascii
        $nohup_bg = "nohup " ascii

    condition:
        // Shebang header ('#!') in small POSIX shell script
        uint16(0) == 0x2123
        and filesize < 64KB
        and (
            ($uid_check and $xattr_quar and $nohup_bg) or
            ($extra_pre and ($xattr_quar or $nohup_bg))
        )
}

rule OSX_Downloader_ContagiousInterview_Preinstall_2026 {
    meta:
        description = "Detects 2026 Contagious Interview preinstall shell stagers pivoting to consoleuser and piping tokenized HTTP payloads into sh"
        author = "Chandra Kant Bauri"
        date = "2026-11-29"
        hash_pkg = "3a7fedfeb42f13b2c368c195ec83b8e8c952df7fd506133210868f3eeb06b51d"
        hash_script = "6b58e2ebb2d7a97872e851620d4e71ecb322ad4e7b61417c725a9f9042fd0157"
        malware_family = "Contagious Interview (BeaverTail / OtterCookie)"

    strings:
        $uid_check = "[ \"$(id -u)\" -eq 0 ] && [ -n \"$consoleuser\" ]" ascii
        $sudo_sh = "sudo -u \"$consoleuser\" sh -c" ascii
        $c2_ip = "162.0.239.85:3000/task/mac" ascii
        $curl_sh = /curl\s+-[a-zA-Z]*L[a-zA-Z]*\s+['"]https?:\/\/[^'"]+\/task\/mac\?token=[^'"]+['"]\s*\|\s*sh/ ascii

    condition:
        // Shebang header ('#!') in small POSIX shell script
        uint16(0) == 0x2123
        and filesize < 64KB
        and (
            ($c2_ip and $curl_sh) or
            ($uid_check and $sudo_sh and $c2_ip)
        )
}

rule OSX_Stealer_Banshee {
    meta:
        description = "Banshee Stealer "
        author = "Chandra Kant Bauri"
        date = "2026-11-29"
        hash_fat = "ce371a92e905d12cb16b5c273429ae91d6ff5485dda04bfedf002d2006856038"
        hash_arm64 = "6d93358ae755823bd3a7b3193e6d8f9012e4e55d4e661d1ea1e7371b88e6ea8a"
        malware_family = "Banshee Stealer"

    strings:
        // ARM64 64-bit rolling XOR string decryption loop (and/lsr/ldrb/eor/strb/add, 0x10000163c..0x100001650)
        $arm64_xprotect_xor_loop = { 0B 09 7D 92 2B 25 CB 9A 4C 01 40 39 8B 01 0B 4A 4B 15 00 38 08 21 00 91 }

        // ARM64 repeating-key ZIP XOR encryption loop (sdiv/msub/ldrb/eor/strb/add, 0x100001b74..0x100001b8c)
        $arm64_zip_xor_loop = { 0A 0D C0 1A 4A A1 00 1B CA 4A 6A 38 8B 6A 68 38 6A 01 0A 4A 8A 6A 28 38 08 05 00 91 }

        // Encrypted __TEXT,__const heads shared across x86_64 and arm64 slices
        $enc_extensions_head = { E5 53 F6 91 2A 7A 1A A8 F7 58 F5 89 27 74 1F B9 EF 52 F6 96 2A 74 16 AD }
        $enc_c2_ip = { D3 4F B5 79 B7 26 86 51 8A 15 F3 38 BB 27 98 5D 88 15 F5 30 A2 68 D9 0C }
        $enc_wallet_list = { 36 3D 12 A3 C4 C0 9A 8C 0B 2A 19 B2 C2 9D C2 88 1F 29 18 B3 9E 88 D0 85 }
        $enc_safari_script = { 86 25 27 A4 0E 92 B4 89 E0 71 26 B5 50 F7 D1 CD FC 32 27 B4 45 EF 9D CF }

        // Build key / campaign token and ad-hoc signing identifier
        $build_token = "7hsaHicTxe25WLb38j6RTPZfJDmkIB" ascii
        $sign_id = "Setup-555549444f8555f7288932f781212ec8908284f8" ascii

        // Imported POSIX symbols required for profile regex & shell dispatch
        $imp_regcomp = "_regcomp" ascii
        $imp_popen = "_popen" ascii

    condition:
        // Mach-O headers (FAT Universal or thin 64-bit)
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        )
        and filesize > 50KB and filesize < 2MB
        and (
            ($arm64_xprotect_xor_loop and $arm64_zip_xor_loop and $imp_regcomp and $imp_popen) or
            (3 of ($enc_extensions_head, $enc_c2_ip, $enc_wallet_list, $enc_safari_script) and ($arm64_xprotect_xor_loop or $build_token)) or
            ($build_token and $sign_id)
        )
}
