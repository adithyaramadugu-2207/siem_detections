// Description: An installed macOS application is referenced in a dependency rewrite from an rpath library to temporary storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Changing an installed executable to reference a writable location can persist across launches.
// Source: macOS process creation with host, target image and arguments.
// Tuning: Exclude verified packaging jobs. Compare load commands and code signatures with the approved release and confirm the changed dependency.
// MITRE ATT&CK: T1554
// Enterprise visibility: Partial
// Related YARA-L rule: review_app_dependency_rewrite

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)install_name_tool$/i
| CommandLine=/\s+-change\s+@rpath\//i
| CommandLine=/\.dylib\s+\/tmp\//i
| CommandLine=/\/Applications\//i
| CommandLine=/\.app\/Contents\/MacOS\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
