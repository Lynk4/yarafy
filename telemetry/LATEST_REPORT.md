# Yarafy Telemetry & Threat Hunting Report

**Last Run:** `2026-12-06T03:07:18.412505+00:00`
**Total Samples Scanned:** `27908` | **Total Rule Hits:** `440`

## Hits Breakdown by Source Feed
| Source Feed | Total Hits |
| :--- | :--- |
| **MalwareBazaar** | `123` |
| **VirusTotal Enterprise** | `19` |
| **Local File** | `298` |

## Hits Breakdown by Platform
| Platform | Total Hits |
| :--- | :--- |
| **MACOS** | `440` |
| **WINDOWS** | `0` |
| **LINUX** | `0` |
| **NON-PE** | `0` |

## Hits Breakdown by YARA Rule
| Rule Name | Total Detections |
| :--- | :--- |
| [`OSX_Malware_EvilQuest_ThiefQuest`](../yara-rules/) | `271` |
| [`OSX_Stealer_AMOS_Generic`](../yara-rules/) | `66` |
| [`OSX_Stealer_AMOS_Generic_2026`](../yara-rules/) | `31` |
| [`OSX_Foxveil_AMOS_Stage4_Generic`](../yara-rules/) | `19` |
| [`OSX_Avenger_Stealer`](../yara-rules/) | `14` |
| [`osx_stealer_icmacos`](../yara-rules/) | `8` |
| [`MALW_macOS_MacSync_Stealer_Universal`](../yara-rules/) | `7` |
| [`Macho_Trojan_CloudSync_Generic`](../yara-rules/) | `5` |
| [`Macho_Trojan_CloudSync_1006YR`](../yara-rules/) | `4` |
| [`APT_macOS_RustBucket_Behavioral_Indicators`](../yara-rules/) | `3` |
| [`Macho_Jockey_Implant`](../yara-rules/) | `2` |
| [`OSX_Stealer_ICMacOS_Icarus_2026`](../yara-rules/) | `2` |
| [`Macho_Trojan_CloudSync_1007YR`](../yara-rules/) | `1` |
| [`Macho_Trojan_CloudSync_DMG`](../yara-rules/) | `1` |
| [`Macho_hVNCRat_generic`](../yara-rules/) | `1` |
| [`Macho_hVNCRat_campaign`](../yara-rules/) | `1` |
| [`Macho_hVNCRat_shelldropper`](../yara-rules/) | `1` |
| [`macOS_Backdoor_C5_Implant`](../yara-rules/) | `1` |
| [`OSX_Avenger_Stealer_Keychain_Helper`](../yara-rules/) | `1` |
| [`OSX_Stealer_Banshee`](../yara-rules/) | `1` |

## Recent Positive Detections
| Timestamp | Source Feed | Rule | Platform | SHA256 | VT Detection | VT Threat Label |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Malware_EvilQuest_ThiefQuest` | macos_ransomware_evilquest_yar | [`3afb321a3e...`](https://www.virustotal.com/gui/file/3afb321a3e194a41da2ee825c922da21205cf64003e39b73ccc8b3a2fb80acbc) | `43/63` | `trojan.evilquest/thiefquest` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Malware_EvilQuest_ThiefQuest` | macos_ransomware_evilquest_yar | [`6d8b9d052d...`](https://www.virustotal.com/gui/file/6d8b9d052d6a324fced47690234291306cdc744613302a922c72390c4dedae42) | `38/62` | `ransomware.evilquest/thiefquest` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Malware_EvilQuest_ThiefQuest` | macos_ransomware_evilquest_yar | [`1420302b6b...`](https://www.virustotal.com/gui/file/1420302b6b023e7aa665bd421e6dc7808ed91f6c6689aeff35b80124fc04c10b) | `33/55` | `ransomware.evilquest/macransom` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Malware_EvilQuest_ThiefQuest` | macos_ransomware_evilquest_yar | [`d43291684d...`](https://www.virustotal.com/gui/file/d43291684d6412f537d7f2001c21ad58313643a3556b730c287aed2015624a31) | `43/64` | `trojan.macransom/evilquest` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Malware_EvilQuest_ThiefQuest` | macos_ransomware_evilquest_yar | [`f409b05920...`](https://www.virustotal.com/gui/file/f409b059205d9a7700d45022dad179f889f18c58c7a284673975271f6af41794) | `44/63` | `ransomware.evilquest/thiefquest` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_ICMacOS_Icarus_2026` | macos_rat_Generic_rat_yar | [`d9df05a3fb...`](https://www.virustotal.com/gui/file/d9df05a3fb68d302ecf134a1214b609c6ec0a3fb9122907214afac3908b587f4) | `35/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_ICMacOS_Icarus_2026` | macos_rat_Generic_rat_yar | [`e52855d447...`](https://www.virustotal.com/gui/file/e52855d447d152bb698e565f361161cdc8946183ab09bf3cbea89765a2b5ff31) | `35/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_Banshee` | macos_stealers_Generic_stealers_yar | [`f3309b78a4...`](https://www.virustotal.com/gui/file/f3309b78a408a62dd01ad23e2d8401c1117f335bb7e61e7442aeaf2c7b72a0ff) | `32/62` | `trojan.amos/infostl` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`30f97ae88f...`](https://www.virustotal.com/gui/file/30f97ae88f8861eeadeb54854d47078724e52e2ef36dd847180663b7f5763168) | `37/58` | `trojan.amos/stealer` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`07f54b7280...`](https://www.virustotal.com/gui/file/07f54b728016549d0931d6b8ea0ed43b856f1273c1d768e65b972968998e9f50) | `25/42` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`07f54b7280...`](https://www.virustotal.com/gui/file/07f54b728016549d0931d6b8ea0ed43b856f1273c1d768e65b972968998e9f50) | `25/42` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`7f0582f2f3...`](https://www.virustotal.com/gui/file/7f0582f2f33464e703c0c99bb425f5caaf796533bd4748d9e125791ccebb78d5) | `37/62` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`7f0582f2f3...`](https://www.virustotal.com/gui/file/7f0582f2f33464e703c0c99bb425f5caaf796533bd4748d9e125791ccebb78d5) | `37/62` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`57adcdc436...`](https://www.virustotal.com/gui/file/57adcdc436988224fbbfb68463f0aaf911135885302550b7df76ef5bdac7dbdf) | `38/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`57adcdc436...`](https://www.virustotal.com/gui/file/57adcdc436988224fbbfb68463f0aaf911135885302550b7df76ef5bdac7dbdf) | `38/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`84a71a9dde...`](https://www.virustotal.com/gui/file/84a71a9dde6b087613f3036eefaf8ae53c575e0d067b3b5a8a68896438df3f6b) | `37/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`84a71a9dde...`](https://www.virustotal.com/gui/file/84a71a9dde6b087613f3036eefaf8ae53c575e0d067b3b5a8a68896438df3f6b) | `37/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`d3ad6c9325...`](https://www.virustotal.com/gui/file/d3ad6c9325b71044134c77b1e0c97c392a1f8d27f0af041d48325815dc1516db) | `38/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`d3ad6c9325...`](https://www.virustotal.com/gui/file/d3ad6c9325b71044134c77b1e0c97c392a1f8d27f0af041d48325815dc1516db) | `38/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`ab267488d2...`](https://www.virustotal.com/gui/file/ab267488d2c0a6300b61b5c9046cb86fe4a9ac3fe9a615acd374465b3a4b26c2) | `34/59` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`ab267488d2...`](https://www.virustotal.com/gui/file/ab267488d2c0a6300b61b5c9046cb86fe4a9ac3fe9a615acd374465b3a4b26c2) | `34/59` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`77d3ccb2ed...`](https://www.virustotal.com/gui/file/77d3ccb2ed3d0dd7cda49a0aed4da7c46278e70995d8e6768b2188fedcb78703) | `38/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`77d3ccb2ed...`](https://www.virustotal.com/gui/file/77d3ccb2ed3d0dd7cda49a0aed4da7c46278e70995d8e6768b2188fedcb78703) | `38/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`f0a54f2b44...`](https://www.virustotal.com/gui/file/f0a54f2b44e557854b0a5001c4e10185884af945814786f78b86539014f78a16) | `39/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`f0a54f2b44...`](https://www.virustotal.com/gui/file/f0a54f2b44e557854b0a5001c4e10185884af945814786f78b86539014f78a16) | `39/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`0e52566ccf...`](https://www.virustotal.com/gui/file/0e52566ccff4830e30ef45d2ad804eefba4ffe42062919398bf1334aab74dd65) | `39/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`0e52566ccf...`](https://www.virustotal.com/gui/file/0e52566ccff4830e30ef45d2ad804eefba4ffe42062919398bf1334aab74dd65) | `39/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`fe3859f076...`](https://www.virustotal.com/gui/file/fe3859f076f3b34efc4155b7d724b024d193dd20ad2e4638985ffbe15992f27d) | `38/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`fe3859f076...`](https://www.virustotal.com/gui/file/fe3859f076f3b34efc4155b7d724b024d193dd20ad2e4638985ffbe15992f27d) | `38/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`998c38b430...`](https://www.virustotal.com/gui/file/998c38b430097479b015a68d9435dc5b98684119739572a4dff11e085881187e) | `40/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`998c38b430...`](https://www.virustotal.com/gui/file/998c38b430097479b015a68d9435dc5b98684119739572a4dff11e085881187e) | `40/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`ec6ecebe9d...`](https://www.virustotal.com/gui/file/ec6ecebe9d9a6c7df63c6fda709b4bd01b86b2c0f7252c452567a39cf8ac8e26) | `39/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`ec6ecebe9d...`](https://www.virustotal.com/gui/file/ec6ecebe9d9a6c7df63c6fda709b4bd01b86b2c0f7252c452567a39cf8ac8e26) | `39/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`c8613819cb...`](https://www.virustotal.com/gui/file/c8613819cb4978591f4d98edd56bf3fdcc9f52245778416406d5b1e582a7024b) | `20/44` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`c8613819cb...`](https://www.virustotal.com/gui/file/c8613819cb4978591f4d98edd56bf3fdcc9f52245778416406d5b1e582a7024b) | `20/44` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`a91d954fa5...`](https://www.virustotal.com/gui/file/a91d954fa5a9a1f167625e7ac8314a481e32a9dbee4635533b52be21be4e508b) | `36/63` | `trojan.stealer/infostl` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`f284297b7b...`](https://www.virustotal.com/gui/file/f284297b7bf551617553a9c19f101b3aa55f94e3fb60cab2e596e4c287908281) | `37/63` | `trojan.stealer/infostl` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`e5566d680f...`](https://www.virustotal.com/gui/file/e5566d680f0c6484b51bceb7d737340bd43aff97164b24bff8b326d02c038af4) | `34/61` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`ae4f1b9547...`](https://www.virustotal.com/gui/file/ae4f1b9547db90636514df913a422eff22ebf1cf60712e1f1ec5753b6e26a9e8) | `35/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`2d352712ca...`](https://www.virustotal.com/gui/file/2d352712cad9e47d9c8ce0b62589e7c09c2a5dd97bd35bf72140a252cc600ea3) | `35/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`24920ac816...`](https://www.virustotal.com/gui/file/24920ac8165a30fbff61cb0ce77bb50aa7bc389305d381c4485b9d75bc1ad594) | `35/62` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`24920ac816...`](https://www.virustotal.com/gui/file/24920ac8165a30fbff61cb0ce77bb50aa7bc389305d381c4485b9d75bc1ad594) | `35/62` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`2c8d344d44...`](https://www.virustotal.com/gui/file/2c8d344d44ea99bcf32b4b1a4335be2bc549fdea5040571c26a9ae90168b9b6d) | `32/63` | `trojan.stealer/amosstealer` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`2c8d344d44...`](https://www.virustotal.com/gui/file/2c8d344d44ea99bcf32b4b1a4335be2bc549fdea5040571c26a9ae90168b9b6d) | `32/63` | `trojan.stealer/amosstealer` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`e590585751...`](https://www.virustotal.com/gui/file/e590585751712cbcc1dbb7d45a7a04fb1ce8d355671e48337846770f5e74de59) | `34/63` | `trojan.stealer/amosstealer` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`e590585751...`](https://www.virustotal.com/gui/file/e590585751712cbcc1dbb7d45a7a04fb1ce8d355671e48337846770f5e74de59) | `34/63` | `trojan.stealer/amosstealer` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`32f78594c2...`](https://www.virustotal.com/gui/file/32f78594c2647439e016e5e744df36d2033bd232a2cded7cd47d5a4b43b2f68a) | `35/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`32f78594c2...`](https://www.virustotal.com/gui/file/32f78594c2647439e016e5e744df36d2033bd232a2cded7cd47d5a4b43b2f68a) | `35/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`734ecef35b...`](https://www.virustotal.com/gui/file/734ecef35b23df96be5d21fb076e453bd2d3e1a31da62bfa3c74213da4da28ca) | `34/63` | `trojan.stealer/amos` |
| 2026-12-06 03:07:18 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`734ecef35b...`](https://www.virustotal.com/gui/file/734ecef35b23df96be5d21fb076e453bd2d3e1a31da62bfa3c74213da4da28ca) | `34/63` | `trojan.stealer/amos` |
