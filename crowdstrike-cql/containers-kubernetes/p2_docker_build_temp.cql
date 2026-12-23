// Description: Docker build arguments reference a tagged image and shared memory.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: An ephemeral build context can obscure image provenance.
// Source: linux process creation with host, target image and arguments.
// Tuning: Check the actual build context and approved CI agents.
// MITRE ATT&CK: T1612
// Enterprise visibility: Direct
// Related YARA-L rule: p2_docker_build_temp

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)docker$/i
| CommandLine=/\s+build\s+/i
| CommandLine=/\s+-t\s+/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
