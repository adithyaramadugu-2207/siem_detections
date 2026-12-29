// Description: An installed macOS application is referenced in a dependency rewrite from an rpath library to temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1554
// Technique scope: Compromise Host Software Binary (Partial)
// Rule name: Installed macOS application is referenced in a dependency rewrite from an rpath library to temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: installed_macos_application_is_referenced_in_a_dependency_rewrite_from_an_rpath_library_to_temporary_storage
// Severity: HIGH
// Rationale: Changing an installed executable to reference a writable location can persist across launches.
// Source: macOS process creation with host, target image and arguments.
// Tuning: Exclude verified packaging jobs. Compare load commands and code signatures with the approved release and confirm the changed dependency.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)install_name_tool$/i
| CommandLine=/\s+-change\s+@rpath\//i
| CommandLine=/\.dylib\s+\/tmp\//i
| CommandLine=/\/Applications\//i
| CommandLine=/\.app\/Contents\/MacOS\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
