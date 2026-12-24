// Description: Apache startup arguments reference a temporary shared object in a module directive.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A module in writable storage can run inside the server. Success remains unverified.
// MITRE ATT&CK: T1505
// Enterprise visibility: Partial
// Kill chain: Installation
// Data: Linux process launches with command line and parent image.
// False positives and tuning: Exclude development servers and verify the loaded module path and startup configuration.
// Reference: https://attack.mitre.org/techniques/T1505/

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|\/)httpd$/i
| CommandLine=/ -C/i
| CommandLine=/LoadModule /i
| CommandLine=/ \/tmp\//i
| CommandLine=/\.so/i
| table([@timestamp, cid, aid, ComputerName, UserName, ParentBaseFileName, ImageFileName, TargetProcessId])
