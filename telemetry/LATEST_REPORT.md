# Yarafy Telemetry & Threat Hunting Report

**Last Run:** `2026-12-24T15:05:25.498115+00:00`
**Total Samples Scanned:** `29718` | **Total Rule Hits:** `558`

## Hits Breakdown by Source Feed
| Source Feed | Total Hits |
| :--- | :--- |
| **MalwareBazaar** | `241` |
| **VirusTotal Enterprise** | `19` |
| **Local File** | `298` |

## Hits Breakdown by Platform
| Platform | Total Hits |
| :--- | :--- |
| **MACOS** | `558` |
| **WINDOWS** | `0` |
| **LINUX** | `0` |
| **NON-PE** | `0` |

## Hits Breakdown by YARA Rule
| Rule Name | Total Detections |
| :--- | :--- |
| [`OSX_Malware_EvilQuest_ThiefQuest`](../yara-rules/) | `271` |
| [`OSX_Stealer_AMOS_Generic`](../yara-rules/) | `113` |
| [`OSX_Stealer_AMOS_Generic_2026`](../yara-rules/) | `78` |
| [`OSX_Foxveil_AMOS_Stage4_Generic`](../yara-rules/) | `21` |
| [`OSX_Avenger_Stealer`](../yara-rules/) | `20` |
| [`MALW_macOS_MacSync_Stealer_Universal`](../yara-rules/) | `11` |
| [`Macho_Trojan_CloudSync_Generic`](../yara-rules/) | `9` |
| [`Macho_Trojan_CloudSync_1006YR`](../yara-rules/) | `8` |
| [`osx_stealer_icmacos`](../yara-rules/) | `8` |
| [`APT_macOS_RustBucket_Behavioral_Indicators`](../yara-rules/) | `3` |
| [`Macho_Jockey_Implant`](../yara-rules/) | `2` |
| [`OSX_Stealer_ICMacOS_Icarus_2026`](../yara-rules/) | `2` |
| [`OSX_Backdoor_CloudSyncD_Stage2`](../yara-rules/) | `2` |
| [`OSX_Dropper_CloudSyncD_2026`](../yara-rules/) | `2` |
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
| 2026-12-24 15:05:25 | **MalwareBazaar** | `OSX_Avenger_Stealer` | macos_stealers_pam_stealer_yar | [`829cad69bc...`](https://www.virustotal.com/gui/file/829cad69bcfc5792cb27cee7f34f6e55c5131d21c984b954217a0a42d533b6b5) | `27/60` | `trojan.infostl/dk8phu` |
| 2026-12-12 20:15:53 | **MalwareBazaar** | `MALW_macOS_MacSync_Stealer_Universal` | macos_stealers_macsync_yar | [`2d6a46aa4e...`](https://www.virustotal.com/gui/file/2d6a46aa4eb0dd75c1632233c8eed50fd4c0a6c73919d99a188b9fb99af901f7) | `29/61` | `trojan.stealer/multiverze` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`0c0d5120b2...`](https://www.virustotal.com/gui/file/0c0d5120b29bb7a35a96c1d6064b09d7d260b91249d8649a240ee96f768e77c2) | `36/64` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`0c0d5120b2...`](https://www.virustotal.com/gui/file/0c0d5120b29bb7a35a96c1d6064b09d7d260b91249d8649a240ee96f768e77c2) | `36/64` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`77afbc54df...`](https://www.virustotal.com/gui/file/77afbc54df498ec2529e652f601a11ea711857990ed91f234a7e30b6b4c46c95) | `35/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`77afbc54df...`](https://www.virustotal.com/gui/file/77afbc54df498ec2529e652f601a11ea711857990ed91f234a7e30b6b4c46c95) | `35/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`ca2e5fbeef...`](https://www.virustotal.com/gui/file/ca2e5fbeef44ac5c40553d50d85ce65371fc082df75ea61e5adc29c720ca1fc9) | `34/62` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`ca2e5fbeef...`](https://www.virustotal.com/gui/file/ca2e5fbeef44ac5c40553d50d85ce65371fc082df75ea61e5adc29c720ca1fc9) | `34/62` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`cf0358c53e...`](https://www.virustotal.com/gui/file/cf0358c53e99d2e77b49d6b23c7ca1c103a6af8a413604afb73ae29884e5296a) | `35/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`cf0358c53e...`](https://www.virustotal.com/gui/file/cf0358c53e99d2e77b49d6b23c7ca1c103a6af8a413604afb73ae29884e5296a) | `35/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`a59a1157c3...`](https://www.virustotal.com/gui/file/a59a1157c36c5c2d60e3a0bfd2daf1f9de908ae473d2aa53f662969e4e428cb0) | `34/63` | `trojan.stealer/amosstealer` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`a59a1157c3...`](https://www.virustotal.com/gui/file/a59a1157c36c5c2d60e3a0bfd2daf1f9de908ae473d2aa53f662969e4e428cb0) | `34/63` | `trojan.stealer/amosstealer` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`d571b5cb69...`](https://www.virustotal.com/gui/file/d571b5cb69ad8a96023ae5baaf46345bde6737abfb30a7cd23811075c400988b) | `36/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`d571b5cb69...`](https://www.virustotal.com/gui/file/d571b5cb69ad8a96023ae5baaf46345bde6737abfb30a7cd23811075c400988b) | `36/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`b8fe2867ec...`](https://www.virustotal.com/gui/file/b8fe2867ec4c8a95dc84d94c18d718249e1bc01bd6a029b1fdd251b381f19e02) | `33/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`b8fe2867ec...`](https://www.virustotal.com/gui/file/b8fe2867ec4c8a95dc84d94c18d718249e1bc01bd6a029b1fdd251b381f19e02) | `33/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`0b3123d9b9...`](https://www.virustotal.com/gui/file/0b3123d9b97268709f34c4857d0aef6dd645651a2b38836bf910c3f13e0c8b79) | `30/60` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`0b3123d9b9...`](https://www.virustotal.com/gui/file/0b3123d9b97268709f34c4857d0aef6dd645651a2b38836bf910c3f13e0c8b79) | `30/60` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`c923ecf989...`](https://www.virustotal.com/gui/file/c923ecf98992b79ca7129199b050242be73184f5f8b0159eaf6fab9ef854a53f) | `36/63` | `trojan.stealer/atomic` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`c923ecf989...`](https://www.virustotal.com/gui/file/c923ecf98992b79ca7129199b050242be73184f5f8b0159eaf6fab9ef854a53f) | `36/63` | `trojan.stealer/atomic` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`3f3fde29af...`](https://www.virustotal.com/gui/file/3f3fde29afb52716eca81b05f99f10fc8a4abc054d543038ccc3ec35b44c79d5) | `33/62` | `trojan.stealer/infostl` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`3f3fde29af...`](https://www.virustotal.com/gui/file/3f3fde29afb52716eca81b05f99f10fc8a4abc054d543038ccc3ec35b44c79d5) | `33/62` | `trojan.stealer/infostl` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Avenger_Stealer` | macos_stealers_pam_stealer_yar | [`6dc55690f1...`](https://www.virustotal.com/gui/file/6dc55690f1d0817f657f653e501fac03c5e4d9bf3ce6a5b64d4c5b00839d3452) | `28/63` | `trojan.infostl/dk8phu` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Foxveil_AMOS_Stage4_Generic` | macos_stealers_amos_yar | [`6dc55690f1...`](https://www.virustotal.com/gui/file/6dc55690f1d0817f657f653e501fac03c5e4d9bf3ce6a5b64d4c5b00839d3452) | `28/63` | `trojan.infostl/dk8phu` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `MALW_macOS_MacSync_Stealer_Universal` | macos_stealers_macsync_yar | [`bb93605d48...`](https://www.virustotal.com/gui/file/bb93605d48eb53cdd05c9c374939bb9733662bf2198c6c85b4e9659aa34e2523) | `31/60` | `trojan.coins/infostl` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `MALW_macOS_MacSync_Stealer_Universal` | macos_stealers_macsync_yar | [`26bbb2e059...`](https://www.virustotal.com/gui/file/26bbb2e05971221ddd26ebdd48c577c54364512ec474131e7fd999ef06aeb4fd) | `31/60` | `trojan.coins/infostl` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `MALW_macOS_MacSync_Stealer_Universal` | macos_stealers_macsync_yar | [`c9a1617e4c...`](https://www.virustotal.com/gui/file/c9a1617e4c75002c1709991c2df9e005054352f325099c9be4e027f59be62075) | `31/63` | `trojan.coins/infostl` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`a0e66f3067...`](https://www.virustotal.com/gui/file/a0e66f3067e4aaf5b83e45b7845cc43b2fc96032a4398cab7cc9d11f4f962e91) | `38/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`a0e66f3067...`](https://www.virustotal.com/gui/file/a0e66f3067e4aaf5b83e45b7845cc43b2fc96032a4398cab7cc9d11f4f962e91) | `38/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`6746dd10bb...`](https://www.virustotal.com/gui/file/6746dd10bb48cebf2707e2de52d9c9d775c0c1feb7a2b649f4f1b96b0b7a6b2d) | `36/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`6746dd10bb...`](https://www.virustotal.com/gui/file/6746dd10bb48cebf2707e2de52d9c9d775c0c1feb7a2b649f4f1b96b0b7a6b2d) | `36/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`4da50ff780...`](https://www.virustotal.com/gui/file/4da50ff78012df29a5f3ed7c446619532c7295e6de57e78825f269ad8adb6af9) | `35/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`4da50ff780...`](https://www.virustotal.com/gui/file/4da50ff78012df29a5f3ed7c446619532c7295e6de57e78825f269ad8adb6af9) | `35/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`4a89c95613...`](https://www.virustotal.com/gui/file/4a89c956136e2139db310ebdb59eb46794ca5b83a49a1e7792fc8da3b7fe3985) | `36/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`4a89c95613...`](https://www.virustotal.com/gui/file/4a89c956136e2139db310ebdb59eb46794ca5b83a49a1e7792fc8da3b7fe3985) | `36/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`ad4e4eebc4...`](https://www.virustotal.com/gui/file/ad4e4eebc4f98ebcaee63febb78380de87fa70a0644ce573442e1454a033dc38) | `36/62` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`ad4e4eebc4...`](https://www.virustotal.com/gui/file/ad4e4eebc4f98ebcaee63febb78380de87fa70a0644ce573442e1454a033dc38) | `36/62` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`d2ed28dfb5...`](https://www.virustotal.com/gui/file/d2ed28dfb5a1c2881aebbcfb7699b8627ac3d0b13a64c02b80ba77b46a2039fe) | `30/58` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`d2ed28dfb5...`](https://www.virustotal.com/gui/file/d2ed28dfb5a1c2881aebbcfb7699b8627ac3d0b13a64c02b80ba77b46a2039fe) | `30/58` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`22e9942876...`](https://www.virustotal.com/gui/file/22e9942876e2edf957420c321ac1cae4f1d204106bece9a8c422d06be281af76) | `36/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`22e9942876...`](https://www.virustotal.com/gui/file/22e9942876e2edf957420c321ac1cae4f1d204106bece9a8c422d06be281af76) | `36/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`49c0e7a327...`](https://www.virustotal.com/gui/file/49c0e7a3270ec6d5a46e4395b5b2689bd19e1739b919ca47cb1e8961f100d806) | `33/62` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`49c0e7a327...`](https://www.virustotal.com/gui/file/49c0e7a3270ec6d5a46e4395b5b2689bd19e1739b919ca47cb1e8961f100d806) | `33/62` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`72c724f7d2...`](https://www.virustotal.com/gui/file/72c724f7d237350d3c9665398c46c6598e698e00db62bd7f1359d2cb3dfba0b2) | `33/59` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`72c724f7d2...`](https://www.virustotal.com/gui/file/72c724f7d237350d3c9665398c46c6598e698e00db62bd7f1359d2cb3dfba0b2) | `33/59` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`ec8cb583aa...`](https://www.virustotal.com/gui/file/ec8cb583aae3ee96f46411400cd096b072e1434c3d49d941a63c793ccced2f8d) | `32/61` | `trojan.amos/stealer` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`ec8cb583aa...`](https://www.virustotal.com/gui/file/ec8cb583aae3ee96f46411400cd096b072e1434c3d49d941a63c793ccced2f8d) | `32/61` | `trojan.amos/stealer` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`6d4048ca38...`](https://www.virustotal.com/gui/file/6d4048ca384080913195b32bddecdf36e2b5f8160510ae3abc84246dfc135618) | `37/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic_2026` | macos | [`6d4048ca38...`](https://www.virustotal.com/gui/file/6d4048ca384080913195b32bddecdf36e2b5f8160510ae3abc84246dfc135618) | `37/63` | `trojan.stealer/amos` |
| 2026-12-11 08:12:58 | **MalwareBazaar** | `OSX_Stealer_AMOS_Generic` | macos | [`a29f3acaba...`](https://www.virustotal.com/gui/file/a29f3acaba38b98444cbbb0ef678764e8cabacff497267e1f7ed13dcfd923295) | `35/63` | `trojan.stealer/amos` |
