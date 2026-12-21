# Detection Rules Repository

Multi-platform threat detection rules organized by **technology** and **threat category**, generated from verified CISA KEV and vendor threat intelligence advisories.

## Directory Structure

```text
detection-rules-repo/
├── google-secops-yaral/   # Google SecOps (Chronicle) YARA-L 2.0 rules (.yaral)
├── crowdstrike-cql/       # CrowdStrike Falcon LogScale / CQL queries (.cql)
└── sentinelone-dv/        # SentinelOne Deep Visibility queries (.s1ql)
```

Each technology folder is subdivided by category:
- `edge-vpn/` — Perimeter firewalls, VPNs, email/collaboration gateways
- `identity-saas/` — IdP (Entra ID, Okta, PingAM), OAuth/AiTM, SaaS
- `cloud/` — AWS, Azure, GCP, VMware vCenter
- `enterprise-apps/` — SharePoint, Exchange, SAP NetWeaver, Veeam
- `windows-endpoint/` — Windows OS & kernel/endpoint detections

## Conventions
- **Google SecOps YARA-L 2.0:** Rule names omit any `mssp_` prefix and omit `metadata.customer_id = $tenant` so tenant scoping can be applied per deployment.
- **CrowdStrike CQL:** Includes `cid` in output tables for multi-tenant Falcon visibility.
- **SentinelOne Deep Visibility:** Uses standard Deep Visibility query syntax.

## Rule Index (24 Detections × 3 Platforms)

| Threat / Rule | Category | Google SecOps | CrowdStrike Falcon | SentinelOne |
| :--- | :--- | :--- | :--- | :--- |
| PAN-OS GlobalProtect Auth Bypass (CVE-2026-0257) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/panos_globalprotect_auth_bypass.yaral) | [CQL](crowdstrike-cql/edge-vpn/panos_globalprotect_auth_bypass.cql) | [S1](sentinelone-dv/edge-vpn/panos_globalprotect_auth_bypass.s1ql) |
| Fortinet FortiOS & FortiSwitchManager cw_acd RCE (CVE-2025-25249) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/fortinet_cw_acd_rce.yaral) | [CQL](crowdstrike-cql/edge-vpn/fortinet_cw_acd_rce.cql) | [S1](sentinelone-dv/edge-vpn/fortinet_cw_acd_rce.s1ql) |
| Cisco Secure FMC Auth Bypass & RCE (CVE-2026-20079) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/cisco_fmc_auth_bypass_rce.yaral) | [CQL](crowdstrike-cql/edge-vpn/cisco_fmc_auth_bypass_rce.cql) | [S1](sentinelone-dv/edge-vpn/cisco_fmc_auth_bypass_rce.s1ql) |
| Microsoft SharePoint ToolShell Chain (CVE-2025-49704 et al.) | `enterprise-apps` | [YARA-L](google-secops-yaral/enterprise-apps/sharepoint_toolshell_webshell.yaral) | [CQL](crowdstrike-cql/enterprise-apps/sharepoint_toolshell_webshell.cql) | [S1](sentinelone-dv/enterprise-apps/sharepoint_toolshell_webshell.s1ql) |
| Help-Desk Vishing & OAuth/AiTM Token Theft | `identity-saas` | [YARA-L](google-secops-yaral/identity-saas/vishing_oauth_aitm_token_theft.yaral) | [CQL](crowdstrike-cql/identity-saas/vishing_oauth_aitm_token_theft.cql) | [S1](sentinelone-dv/identity-saas/vishing_oauth_aitm_token_theft.s1ql) |
| Ivanti Connect Secure Auth Bypass & PrivEsc (CVE-2026-104935 et al.) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/ivanti_connect_secure_chain.yaral) | [CQL](crowdstrike-cql/edge-vpn/ivanti_connect_secure_chain.cql) | [S1](sentinelone-dv/edge-vpn/ivanti_connect_secure_chain.s1ql) |
| Cross-Cloud Non-Human Identity (NHI) Abuse | `cloud` | [YARA-L](google-secops-yaral/cloud/cloud_nhi_anomalous_auth_discovery.yaral) | [CQL](crowdstrike-cql/cloud/cloud_nhi_anomalous_auth_discovery.cql) | [S1](sentinelone-dv/cloud/cloud_nhi_anomalous_auth_discovery.s1ql) |
| Windows CLFS Driver LPE (CVE-2025-29824, CVE-2025-32701) | `windows-endpoint` | [YARA-L](google-secops-yaral/windows-endpoint/windows_clfs_blf_lpe.yaral) | [CQL](crowdstrike-cql/windows-endpoint/windows_clfs_blf_lpe.cql) | [S1](sentinelone-dv/windows-endpoint/windows_clfs_blf_lpe.s1ql) |
| Microsoft Azure APIM Incorrect Authorization (CVE-2026-139934) | `cloud` | [YARA-L](google-secops-yaral/cloud/azure_apim_secret_access.yaral) | [CQL](crowdstrike-cql/cloud/azure_apim_secret_access.cql) | [S1](sentinelone-dv/cloud/azure_apim_secret_access.s1ql) |
| Veeam Service Provider Console Auth Bypass (CVE-2026-58072, CVE-2026-58073) | `enterprise-apps` | [YARA-L](google-secops-yaral/enterprise-apps/veeam_spc_auth_bypass.yaral) | [CQL](crowdstrike-cql/enterprise-apps/veeam_spc_auth_bypass.cql) | [S1](sentinelone-dv/enterprise-apps/veeam_spc_auth_bypass.s1ql) |
| Citrix NetScaler ADC & Gateway Auth Bypass (CVE-2026-19490 et al.) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/citrix_netscaler_auth_bypass.yaral) | [CQL](crowdstrike-cql/edge-vpn/citrix_netscaler_auth_bypass.cql) | [S1](sentinelone-dv/edge-vpn/citrix_netscaler_auth_bypass.s1ql) |
| F5 BIG-IP Privileged API Abuse (CVE-2026-41225) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/f5_bigip_privileged_api_abuse.yaral) | [CQL](crowdstrike-cql/edge-vpn/f5_bigip_privileged_api_abuse.cql) | [S1](sentinelone-dv/edge-vpn/f5_bigip_privileged_api_abuse.s1ql) |
| SAP NetWeaver AS ABAP Signature Bypass (CVE-2026-120017) | `enterprise-apps` | [YARA-L](google-secops-yaral/enterprise-apps/sap_netweaver_signature_bypass.yaral) | [CQL](crowdstrike-cql/enterprise-apps/sap_netweaver_signature_bypass.cql) | [S1](sentinelone-dv/enterprise-apps/sap_netweaver_signature_bypass.s1ql) |
| Broadcom VMware vCenter vmdir Auth Bypass (CVE-2026-123903) | `cloud` | [YARA-L](google-secops-yaral/cloud/vmware_vcenter_vmdir_auth_bypass.yaral) | [CQL](crowdstrike-cql/cloud/vmware_vcenter_vmdir_auth_bypass.cql) | [S1](sentinelone-dv/cloud/vmware_vcenter_vmdir_auth_bypass.s1ql) |
| Barracuda ESG OS Command Injection & Auth Bypass (CVE-2026-151754, CVE-2026-116606) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/barracuda_esg_cmd_injection.yaral) | [CQL](crowdstrike-cql/edge-vpn/barracuda_esg_cmd_injection.cql) | [S1](sentinelone-dv/edge-vpn/barracuda_esg_cmd_injection.s1ql) |
| Ping Identity PingAM Disallowed Inputs (CVE-2026-133146) | `identity-saas` | [YARA-L](google-secops-yaral/identity-saas/ping_identity_pingam_disallowed_inputs.yaral) | [CQL](crowdstrike-cql/identity-saas/ping_identity_pingam_disallowed_inputs.cql) | [S1](sentinelone-dv/identity-saas/ping_identity_pingam_disallowed_inputs.s1ql) |
| SonicWall SMA 1000 REST API Auth Bypass (CVE-2026-152654) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/sonicwall_sma1000_rest_api_auth_bypass.yaral) | [CQL](crowdstrike-cql/edge-vpn/sonicwall_sma1000_rest_api_auth_bypass.cql) | [S1](sentinelone-dv/edge-vpn/sonicwall_sma1000_rest_api_auth_bypass.s1ql) |
| Mitel MiCollab & MiVoice Business SVI Multi-Flaw Exploitation (CVE-2026-146857 et al.) | `edge-vpn` | [YARA-L](google-secops-yaral/edge-vpn/mitel_micollab_mivb_exploit.yaral) | [CQL](crowdstrike-cql/edge-vpn/mitel_micollab_mivb_exploit.cql) | [S1](sentinelone-dv/edge-vpn/mitel_micollab_mivb_exploit.s1ql) |
| Infostealers & Browser Session-Cookie / Credential Harvesting | `windows-endpoint` | [YARA-L](google-secops-yaral/windows-endpoint/infostealer_browser_cookie_cred_access.yaral) | [CQL](crowdstrike-cql/windows-endpoint/infostealer_browser_cookie_cred_access.cql) | [S1](sentinelone-dv/windows-endpoint/infostealer_browser_cookie_cred_access.s1ql) |
| ClickFix / Fake CAPTCHA Social-Engineering Initial Access | `windows-endpoint` | [YARA-L](google-secops-yaral/windows-endpoint/clickfix_fake_captcha_shell_execution.yaral) | [CQL](crowdstrike-cql/windows-endpoint/clickfix_fake_captcha_shell_execution.cql) | [S1](sentinelone-dv/windows-endpoint/clickfix_fake_captcha_shell_execution.s1ql) |
| BYOVD & Commercialized "EDR Killer" Drivers | `windows-endpoint` | [YARA-L](google-secops-yaral/windows-endpoint/byovd_edr_killer_driver_load_user_path.yaral) | [CQL](crowdstrike-cql/windows-endpoint/byovd_edr_killer_driver_load_user_path.cql) | [S1](sentinelone-dv/windows-endpoint/byovd_edr_killer_driver_load_user_path.s1ql) |
| Ransomware Recovery Denial, Shadow Copy Deletion & Kerberos Lateral Movement | `windows-endpoint` | [YARA-L](google-secops-yaral/windows-endpoint/ransomware_recovery_denial_or_kerberoasting.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ransomware_recovery_denial_or_kerberoasting.cql) | [S1](sentinelone-dv/windows-endpoint/ransomware_recovery_denial_or_kerberoasting.s1ql) |
| Legitimate RMM Tool Abuse for Stealthy Persistence | `windows-endpoint` | [YARA-L](google-secops-yaral/windows-endpoint/rmm_tool_user_path_execution.yaral) | [CQL](crowdstrike-cql/windows-endpoint/rmm_tool_user_path_execution.cql) | [S1](sentinelone-dv/windows-endpoint/rmm_tool_user_path_execution.s1ql) |
| CI/CD & Open-Source Supply Chain Compromise | `enterprise-apps` | [YARA-L](google-secops-yaral/enterprise-apps/cicd_package_manager_spawning_shell_or_exfil.yaral) | [CQL](crowdstrike-cql/enterprise-apps/cicd_package_manager_spawning_shell_or_exfil.cql) | [S1](sentinelone-dv/enterprise-apps/cicd_package_manager_spawning_shell_or_exfil.s1ql) |
