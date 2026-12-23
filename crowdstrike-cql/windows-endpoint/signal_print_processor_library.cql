// Description: Registry utility sets the driver for a print processor.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A new print processor library can load inside the privileged spooler.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Review print management jobs and compare the loaded module against the signed print package.
// MITRE ATT&CK: T1547.012
// Enterprise visibility: Direct
// Related YARA-L rule: signal_print_processor_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Control\\Print\\Environments/i
| CommandLine=/\\Print\s+Processors\\/i
| CommandLine=/\/v\s+Driver/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
