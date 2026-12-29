// Description: A vLLM serving process explicitly trusts model repository code.
// CVE: No specific CVE mapped
// MITRE ATT&CK: Unmapped
// Technique scope: Context only (no Enterprise technique assigned)
// Rule name: VLLM serving process explicitly trusts model repository code
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | AI and ML
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: vllm_serving_process_explicitly_trusts_model_repository_code
// Severity: MEDIUM
// OWASP LLM 2026: LLM04
// MITRE ATLAS (related behavior): AML.T0010.003
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(vllm|python([23](\.[0-9]+)?)?)(\.exe)?$/i
| CommandLine=/\bvllm(\.exe)?["\x27]?\s+serve\s+(.+\s)?--trust-remote-code(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
