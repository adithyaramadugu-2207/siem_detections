// Description: Docker build arguments reference a tagged image and shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1612
// Technique scope: Build Image on Host (Direct)
// Rule name: Docker build arguments reference a tagged image and shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Containers kubernetes
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: docker_build_arguments_reference_a_tagged_image_and_shared_memory
// Severity: MEDIUM
// Rationale: An ephemeral build context can obscure image provenance.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Check the actual build context and approved CI agents.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)docker$/i
| CommandLine=/\s+build\s+/i
| CommandLine=/\s+-t\s+/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
