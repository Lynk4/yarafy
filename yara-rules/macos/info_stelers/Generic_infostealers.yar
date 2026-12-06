rule OSX_Stealer_CrashStealer_2026 {
    meta:
        description = "CrashStealer s "
        author = "Chandra..."
        date = "2026-12-02"
        sample_sha256_arm64 = "a1966a6d6f54a025f30d55571d21d6537977ca73ffa734c13494b9c806cd7007"

    strings:
        // Custom Objective-C phishing dialog class inside __TEXT,__objc_classname
        $objc_perm = "_PermDialogHelper" ascii

        // Unobfuscated C/C++ telemetry & staging strings inside __TEXT,__cstring
        $str_browser = "collectBrowserData: entry outputDir=%s skipSafari=%d" ascii
        $str_software = "collectSoftwareTargets: entry outputDir=%s skipTCCProtected=%d" ascii
        $str_filesearch = "runFileSearcher: entry outputDir=%s skipTCCProtected=%d" ascii
        $str_collect_ext = "collectFirefoxExtensions: entry outputDir=%s" ascii
        $str_salt = "panel_salt_v1" ascii
        $str_fallback_salt = "set CONFIG_CRYPTO_SALT for production" ascii
        $str_encrypt_msg = "Collected %d files in %.1fs, encrypting..." ascii
        $str_wait_fda = "Waiting for Full Disk Access..." ascii

        // ARM64 PBKDF2-HMAC-SHA256 (10,000 iterations) call setup in sub_10020f910
        $pbkdf2_arm64 = { 40 00 80 52 E1 03 13 AA E2 03 16 AA }

    condition:
        (
            uint32(0) == 0xfeedfacf or
            uint32(0) == 0xcffaedfe or
            uint32(0) == 0xcafebabe or
            uint32(0) == 0xbebafeca
        ) and
        filesize > 500KB and
        filesize < 15MB and
        $objc_perm and
        4 of ($str_browser, $str_software, $str_filesearch, $str_collect_ext, $str_salt, $str_fallback_salt, $str_encrypt_msg, $str_wait_fda) and
        (
            $str_salt or
            $pbkdf2_arm64 or
            $str_fallback_salt
        )
}
