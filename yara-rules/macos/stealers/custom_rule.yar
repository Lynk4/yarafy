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
