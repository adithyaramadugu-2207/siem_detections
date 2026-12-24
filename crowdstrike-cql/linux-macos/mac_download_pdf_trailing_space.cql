// Description: A process image under a macOS user Downloads directory ends with a PDF extension and one space.
// CVE: No specific CVE mapped
// Rule name: Process image under a macOS user Downloads directory ends with a PDF extension and one space
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: process_image_under_a_macos_user_downloads_directory_ends_with_a_pdf_extension_and_one_space
// Severity: HIGH
// Rationale: A trailing space can disguise an executable as a document.
// Source: macOS process creation with untrimmed full executable path and hostname.
// Tuning: Verify raw filename bytes and image identity and exclude approved test fixtures.
// MITRE ATT&CK: T1036.006
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Mac
| ImageFileName=/^\/Users\/.*\/Downloads\/.*\.pdf $/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
