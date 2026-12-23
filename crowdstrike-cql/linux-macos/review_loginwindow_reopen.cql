// Description: A host-specific macOS login window change references a temporary application for reopening.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Session restoration may launch the application at sign-in.
// Source: macOS process creation with host, parent image, target image and arguments.
// Tuning: Verify the saved application entry, login settings and subsequent process launch. Exclude managed restore workflows.
// MITRE ATT&CK: T1547.007
// Enterprise visibility: Partial
// Related YARA-L rule: review_loginwindow_reopen

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)defaults$/i
| CommandLine=/-currentHost/i
| CommandLine=/\s+write\s+/i
| CommandLine=/com\.apple\.loginwindow/i
| CommandLine=/TALAppsToRelaunchAtLogin/i
| CommandLine=/\/tmp\//i
| CommandLine=/\.app/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
