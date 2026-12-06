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

rule OSX_Dropper_CloudSyncD_2026 {
    meta:
        description = "Detects CloudSyncD 2026 macOS Stage-1,Stage-2 Mach-O"
        author = "Chandra "
        date = "2026-11-30"
        sample_sha256_fat = "524a7bcc8edcadc6f4381459f79769e1ec534aa78f66e5c38a6678bd55cf2572"
        sample_sha256_arm64 = "f4c69df185344fdb08c0d1c342f92a688727e3715e0c630fb6b26d515c35183d"

    strings:
        // Zero-width Unicode UTF-8 pair in __TEXT,__cstring: U+200C \0 U+200B \0
        $zwc_utf8_pair = { E2 80 8C 00 E2 80 8B 00 }

        // ARM64 zwc::encode_byte bit-tester: sxtb w8, w0 ... mov w2, #3 ... tst w20, #0x40 ... tst w20, #0x20
        $zwc_arm64_encoder = { 08 1C 00 13 7F 7E 00 A9 7F 0A 00 F9 [28-40] 62 00 80 52 [4] 9F 02 1A 72 [16] 9F 02 1B 72 }

        // Compile-time string obfuscator sobf::K 32-byte key table
        $sobf_keytab = { D7 19 BF 57 E6 5B A0 9D E1 BA CD B1 82 C9 91 18 ED AF D5 18 FD 3A 4A 97 97 BC AD 22 1A DB 81 51 }

        // ARM64 sobf::reveal rolling XOR loop: mov w9, #0x83; mul x9, x22, x9; and x11, x22, #0x1f ... eor x3
        $sobf_arm64_reveal = { 69 10 80 52 C9 7E 09 9B CB 12 40 92 [20-32] 8C 01 09 4A 8C 01 0B 4A 8C 01 0D 4A }

        // Decoy Cocoa UI class & URL delegate identifiers shared across x86_64/arm64
        $ui_modern_status = "ModernStatusWindow" ascii
        $ui_alert_handler = "AlertButtonHandler" ascii
        $url_delegate = "CSURLInsecureDelegate" ascii

        // Embedded universal Mach-O header header inside __TEXT,__const (x86_64 + arm64)
        $emb_fat_header = { CA FE BA BE 00 00 00 02 01 00 00 07 00 00 00 03 }
        $sigma = "expand 32-byte k" ascii

    condition:
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        ) and
        filesize > 200KB and
        filesize < 5MB and
        $zwc_utf8_pair and
        1 of ($sobf_keytab, $sobf_arm64_reveal, $zwc_arm64_encoder) and
        2 of ($ui_modern_status, $ui_alert_handler, $url_delegate, $emb_fat_header, $sigma)
}

rule OSX_Backdoor_CloudSyncD_Stage2 {
    meta:
        description = "Stage-2 Mach-O ChaCha20-Poly1305"
        author = "Chandra "
        date = "2026-11-30"
        sample_sha256_stage2_fat = "071d58f590d155b8ef991a9fe6f9c0a85ccc190d5266c770b5296e4550e084a5"
        sample_sha256_stage2_arm64 = "74fea25aba11fef0572ecef3dda0c819e6841150f3154bee2e26ec71c06c85ed"

    strings:
        $sigma = "expand 32-byte k" ascii
        $url_delegate = "CSURLInsecureDelegate" ascii
        $sobf_keytab = { D7 19 BF 57 E6 5B A0 9D E1 BA CD B1 82 C9 91 18 ED AF D5 18 FD 3A 4A 97 97 BC AD 22 1A DB 81 51 }
        $sobf_arm64_reveal = { 69 10 80 52 C9 7E 09 9B CB 12 40 92 [20-32] 8C 01 09 4A 8C 01 0B 4A 8C 01 0D 4A }
        // ARM64 chacha20_block core: mov w10, #10; ldp w4, w8, [x1, #56]; add/eor/ror #16; add; eor/ror #20; add/eor/ror #24
        $chacha20_arm64_qr = { 4A 01 80 52 24 20 47 29 8C 01 13 0B 31 02 0C 4A 31 42 91 13 [4] B3 00 13 4A 73 52 93 13 6C 02 0C 0B 91 01 11 4A 31 62 91 13 }

    condition:
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        ) and
        filesize > 100KB and
        filesize < 2MB and
        $sigma and
        $url_delegate and
        1 of ($sobf_keytab, $sobf_arm64_reveal, $chacha20_arm64_qr)
}

rule OSX_Stealer_PamStealer_2026 {
    meta:
        description = "Detects PamStealer (2026) Rust "
        author = "Chandra Kant..."
        date = "2026-12-06"
        sample_sha256 = "06fdd1d97df1105c542ddb881d751b659d555b5522c266f6364dae9f350fcfd0"
        code_identifier = "avenger_agent-bacc7f3ef1dfcbdb"

    strings:
        // Stage-2 ad-hoc code-signing identifier prefix
        $code_id = "avenger_agent-" ascii

        // PAM authentication prompt & validation loop
        $pam_dylib = "/usr/lib/libpam.2.dylib" ascii
        $pam_start = "_pam_start" ascii
        $pam_auth = "_pam_authenticate" ascii
        $ui_secure = "NSSecureTextField" ascii
        $ui_resp = "makeFirstResponder:" ascii

        // Embedded arm64 MH_EXECUTE Mach-O headers & dropped helper symbols
        $mh_arm64_exec = { CF FA ED FE 0C 00 00 01 00 00 00 00 02 00 00 00 }
        $ls_insert = "_LSSharedFileListInsertItemURL" ascii
        $kc_copy = "_SecItemCopyMatching" ascii
        $kc_genpw = "_kSecClassGenericPassword" ascii

        // Anti-analysis (PT_DENY_ATTACH direct syscall, exception ports, SIP)
        $svc_ptrace = { F0 03 13 AA E0 03 08 AA 01 00 80 D2 02 00 80 D2 03 00 80 D2 01 10 00 D4 }
        $anti_exc = "_task_get_exception_ports" ascii
        $anti_sip = "_csr_get_active_config" ascii

        // Persistence, pasteboard clipper, SQLite, tar packaging & XChaCha20 crypto
        $sm_reg = "registerAndReturnError:" ascii
        $pb_clear = "clearContents" ascii
        $pb_set = "setString:forType:" ascii
        $sqlite_open = "_sqlite3_open_v2" ascii
        $xchacha_const = "expand 32-byte k" ascii
        $tar_longlink = "././@LongLink" ascii

    condition:
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        ) and
        filesize > 200KB and
        filesize < 20MB and
        (
            (
                $code_id and
                $pam_dylib and
                $pam_auth and
                3 of ($ls_insert, $kc_copy, $sm_reg, $anti_sip, $xchacha_const)
            )
            or
            (
                // Renamed / future build behavioral + embedded helper cluster
                all of ($pam_dylib, $pam_start, $pam_auth, $ui_secure, $ui_resp) and
                #mh_arm64_exec >= 3 and
                all of ($ls_insert, $kc_copy, $kc_genpw) and
                4 of ($svc_ptrace, $anti_exc, $anti_sip, $sm_reg, $pb_clear, $pb_set, $sqlite_open, $xchacha_const, $tar_longlink)
            )
        )
}
rule OSX_Stealer_Amnesia_2026 {
    meta:
        description = " AmnesiaStealer (2026) Rust Mach-O"
        author = "Chandra kant"
        date = "2026-12-01"
        sample_sha256_fat = "de5748aac4a4d4cb48cf050652679e6bc49eda33d9ffaa0d280b578122fab55a"
        sample_sha256_x86_64 = "a7d783045ff26c77295cc8bb02cacd10c594bdff8aa2d5f76d7291c0a382cc02"
        sample_sha256_arm64 = "dc34bacca414ed7ce80a6651accd8e30029c2f820566e1bec9de416651accd8e"

    strings:
        // Fixed 4,064-byte builder configuration markers in __TEXT,__const
        $cfg_begin = "__AMCFG_BEGIN__" ascii
        $cfg_end = "__AMCFG__END__" ascii

        // macOS 26+ TCC.db SQLite Full Disk Access injection and APFS snapshot mount path
        $tcc_sql = "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, indirect_object_identifier, flags, last_modified) VALUES ('kTCCServiceSystemPolicyAllFiles'" ascii
        $tcc_snap = "/tmp/.snap_tcc" ascii

        // Destructive Safe Storage Keychain provision fallback for macOS 26+
        $provision_dbg = "no keys recovered, attempting provision fallback (destructive)" ascii
        $partition_acl = "apple-tool:,apple:,teamid:EQHXZ8M8AV" ascii

        // Persistent BOT_URL stream_module staging and diagnostic prefix
        $stream_ep = "/otherassets/stream_module" ascii
        $stream_dir = "/.local/share/.stream" ascii
        $dbg_tag = "[HYBRID_DEBUG]" ascii

    condition:
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        ) and
        filesize > 500KB and
        filesize < 15MB and
        $cfg_begin and
        $cfg_end and
        3 of ($tcc_sql, $tcc_snap, $provision_dbg, $partition_acl, $stream_ep, $stream_dir, $dbg_tag)
}
