// Description: A process image under a macOS user Downloads directory ends with a PDF extension and one space.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A trailing space can disguise an executable as a document.
// Source: macOS process creation with untrimmed full executable path and hostname.
// Tuning: Verify raw filename bytes and image identity and exclude approved test fixtures.
// MITRE ATT&CK: T1036.006
// Enterprise visibility: Partial
// Related YARA-L rule: p2_mac_download_pdf_trailing_space

#event_simpleName=ProcessRollup2 event_platform=Mac
| ImageFileName=/^\/Users\/.*\/Downloads\/.*\.pdf $/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
