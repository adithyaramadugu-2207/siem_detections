// Description: A vLLM serving process explicitly trusts model repository code.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// OWASP LLM 2026: LLM04
// MITRE ATLAS (related behavior): AML.T0010.003
// Related YARA-L rule: ai_vllm_remote_code_enabled
// MITRE ATT&CK: Unmapped
// Enterprise visibility: Context

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])(vllm|python([23](\.[0-9]+)?)?)(\.exe)?$/i
| CommandLine=/\bvllm(\.exe)?["\x27]?\s+serve\s+(.+\s)?--trust-remote-code(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
