// Description: Apache startup arguments reference a temporary shared object in a module directive.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1505
// Technique scope: Server Software Component (Partial)
// Rule name: Apache startup arguments reference a temporary shared object in a module directive
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, TargetProcessId
// Related YARA-L rule: apache_startup_arguments_reference_a_temporary_shared_object_in_a_module_directive
// Severity: MEDIUM
// Rationale: A module in writable storage can run inside the server. Success remains unverified.
// Enterprise visibility: Partial
// Kill chain: Installation
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude development servers and verify the loaded module path and startup configuration.
// Reference: https://attack.mitre.org/techniques/T1505/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)httpd$/i
| CommandLine=/LoadModule /i
| CommandLine=/ -C/i
| CommandLine=/ \/tmp\//i
| CommandLine=/\.so/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
