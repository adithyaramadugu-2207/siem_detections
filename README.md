# Detection Rules Repository

Multi-platform threat detection rules organized by **technology** and **feasibility**:
- **Google SecOps SIEM (`google-secops-yaral/`):** 151 YARA-L 2.0 rules across all log source categories (network, proxy, DNS, cloud, IdP, WAF, email, K8s, DB/DLP, and endpoint).
- **CrowdStrike Falcon (`crowdstrike-cql/`) & SentinelOne (`sentinelone-dv/`):** 39 EDR queries each, scoped strictly to host/endpoint-observable behaviors (process, file, registry, driver, local network).

## Directory Structure

```text
detection-rules-repo/
├── google-secops-yaral/   # 151 Google SecOps YARA-L 2.0 rules (.yaral)
├── crowdstrike-cql/       # 39 CrowdStrike Falcon CQL queries (.cql)
└── sentinelone-dv/        # 39 SentinelOne Deep Visibility queries (.s1ql)
```

## Conventions
- **Google SecOps YARA-L 2.0:** Rule names omit any `mssp_` prefix and omit `metadata.customer_id = $tenant`.
- **Feasibility-First Placement:** Cloud control-plane, firewall/proxy/DNS, WAF, IdP, and email-gateway rules live in SIEM only; host/endpoint rules live in both SIEM and EDR.

## Complete Rule Index

| Rule Slug | Log Source Category | Deployment | Google SecOps | CrowdStrike Falcon | SentinelOne |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `azure_apim_secret_access` | `cloud` | SIEM Only | [YARA-L](google-secops-yaral/cloud/azure_apim_secret_access.yaral) | — | — |
| `cloud_audit_logging_disabled_or_tampered` | `cloud` | SIEM Only | [YARA-L](google-secops-yaral/cloud/cloud_audit_logging_disabled_or_tampered.yaral) | — | — |
| `cloud_nhi_anomalous_auth_discovery` | `cloud` | SIEM Only | [YARA-L](google-secops-yaral/cloud/cloud_nhi_anomalous_auth_discovery.yaral) | — | — |
| `cloud_public_storage_bucket_or_snapshot_exposure` | `cloud` | SIEM Only | [YARA-L](google-secops-yaral/cloud/cloud_public_storage_bucket_or_snapshot_exposure.yaral) | — | — |
| `vmware_vcenter_vmdir_auth_bypass` | `cloud` | SIEM Only | [YARA-L](google-secops-yaral/cloud/vmware_vcenter_vmdir_auth_bypass.yaral) | — | — |
| `cloud_assume_role_cross_account_sts` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_assume_role_cross_account_sts.yaral) | — | — |
| `cloud_audit_logging_disabled_or_tampered` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_audit_logging_disabled_or_tampered.yaral) | — | — |
| `cloud_ec2_vm_compute_instance_mass_launch` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_ec2_vm_compute_instance_mass_launch.yaral) | — | — |
| `cloud_guardduty_or_security_center_disabled` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_guardduty_or_security_center_disabled.yaral) | — | — |
| `cloud_iam_user_or_access_key_created` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_iam_user_or_access_key_created.yaral) | — | — |
| `cloud_kms_key_scheduled_deletion_or_disable` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_kms_key_scheduled_deletion_or_disable.yaral) | — | — |
| `cloud_public_storage_bucket_or_snapshot_exposure` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_public_storage_bucket_or_snapshot_exposure.yaral) | — | — |
| `cloud_root_account_console_login` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_root_account_console_login.yaral) | — | — |
| `cloud_secrets_manager_or_keyvault_bulk_read` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_secrets_manager_or_keyvault_bulk_read.yaral) | — | — |
| `cloud_security_group_open_ingress_0_0_0_0` | `cloud-infrastructure` | SIEM Only | [YARA-L](google-secops-yaral/cloud-infrastructure/cloud_security_group_open_ingress_0_0_0_0.yaral) | — | — |
| `k8s_anonymous_api_access_allowed` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_anonymous_api_access_allowed.yaral) | — | — |
| `k8s_cluster_admin_rolebinding_created` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_cluster_admin_rolebinding_created.yaral) | — | — |
| `k8s_container_escape_nsenter_or_mount` | `containers-kubernetes` | SIEM + EDR | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_container_escape_nsenter_or_mount.yaral) | [CQL](crowdstrike-cql/containers-kubernetes/k8s_container_escape_nsenter_or_mount.cql) | [S1](sentinelone-dv/containers-kubernetes/k8s_container_escape_nsenter_or_mount.s1ql) |
| `k8s_daemonset_created_for_persistence` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_daemonset_created_for_persistence.yaral) | — | — |
| `k8s_hostpath_mount_root_filesystem` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_hostpath_mount_root_filesystem.yaral) | — | — |
| `k8s_pod_exec_interactive_shell` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_pod_exec_interactive_shell.yaral) | — | — |
| `k8s_privileged_pod_created` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_privileged_pod_created.yaral) | — | — |
| `k8s_secrets_list_or_get_burst` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_secrets_list_or_get_burst.yaral) | — | — |
| `k8s_service_account_token_access_in_pod` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_service_account_token_access_in_pod.yaral) | — | — |
| `k8s_untrusted_public_image_deployed` | `containers-kubernetes` | SIEM Only | [YARA-L](google-secops-yaral/containers-kubernetes/k8s_untrusted_public_image_deployed.yaral) | — | — |
| `db_audit_logging_disabled_or_altered` | `database-dlp-storage` | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_audit_logging_disabled_or_altered.yaral) | — | — |
| `db_bulk_table_export_or_dump` | `database-dlp-storage` | SIEM + EDR | [YARA-L](google-secops-yaral/database-dlp-storage/db_bulk_table_export_or_dump.yaral) | [CQL](crowdstrike-cql/database-dlp-storage/db_bulk_table_export_or_dump.cql) | [S1](sentinelone-dv/database-dlp-storage/db_bulk_table_export_or_dump.s1ql) |
| `db_clr_assembly_or_udf_loaded` | `database-dlp-storage` | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_clr_assembly_or_udf_loaded.yaral) | — | — |
| `db_mssql_xp_cmdshell_enabled_or_exec` | `database-dlp-storage` | SIEM + EDR | [YARA-L](google-secops-yaral/database-dlp-storage/db_mssql_xp_cmdshell_enabled_or_exec.yaral) | [CQL](crowdstrike-cql/database-dlp-storage/db_mssql_xp_cmdshell_enabled_or_exec.cql) | [S1](sentinelone-dv/database-dlp-storage/db_mssql_xp_cmdshell_enabled_or_exec.s1ql) |
| `db_new_sysadmin_or_superuser_created` | `database-dlp-storage` | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_new_sysadmin_or_superuser_created.yaral) | — | — |
| `db_unusual_external_ip_db_port_connection` | `database-dlp-storage` | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/db_unusual_external_ip_db_port_connection.yaral) | — | — |
| `dlp_mass_file_download_from_sharepoint_gdrive` | `database-dlp-storage` | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/dlp_mass_file_download_from_sharepoint_gdrive.yaral) | — | — |
| `dlp_sensitive_data_upload_to_personal_cloud` | `database-dlp-storage` | SIEM Only | [YARA-L](google-secops-yaral/database-dlp-storage/dlp_sensitive_data_upload_to_personal_cloud.yaral) | — | — |
| `dlp_usb_removable_media_mass_copy` | `database-dlp-storage` | SIEM + EDR | [YARA-L](google-secops-yaral/database-dlp-storage/dlp_usb_removable_media_mass_copy.yaral) | [CQL](crowdstrike-cql/database-dlp-storage/dlp_usb_removable_media_mass_copy.cql) | [S1](sentinelone-dv/database-dlp-storage/dlp_usb_removable_media_mass_copy.s1ql) |
| `storage_ransomware_mass_file_rename_extension` | `database-dlp-storage` | SIEM + EDR | [YARA-L](google-secops-yaral/database-dlp-storage/storage_ransomware_mass_file_rename_extension.yaral) | [CQL](crowdstrike-cql/database-dlp-storage/storage_ransomware_mass_file_rename_extension.cql) | [S1](sentinelone-dv/database-dlp-storage/storage_ransomware_mass_file_rename_extension.s1ql) |
| `dns_ad_srv_or_ldap_recon_burst` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_ad_srv_or_ldap_recon_burst.yaral) | — | — |
| `dns_direct_outbound_port_53_bypass` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_direct_outbound_port_53_bypass.yaral) | — | — |
| `dns_dynamic_dns_provider_query` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_dynamic_dns_provider_query.yaral) | — | — |
| `dns_external_doh_resolver_bypass` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_external_doh_resolver_bypass.yaral) | — | — |
| `dns_ip_lookup_service_recon` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_ip_lookup_service_recon.yaral) | — | — |
| `dns_null_or_mx_record_tunnel_anomaly` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_null_or_mx_record_tunnel_anomaly.yaral) | — | — |
| `dns_nxdomain_burst_dga_indicator` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_nxdomain_burst_dga_indicator.yaral) | — | — |
| `dns_punycode_xn_domain_phishing` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_punycode_xn_domain_phishing.yaral) | — | — |
| `dns_tunneling_long_subdomain_burst` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_tunneling_long_subdomain_burst.yaral) | — | — |
| `dns_txt_record_query_spike` | `dns` | SIEM Only | [YARA-L](google-secops-yaral/dns/dns_txt_record_query_spike.yaral) | — | — |
| `barracuda_esg_cmd_injection` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/barracuda_esg_cmd_injection.yaral) | — | — |
| `cisco_fmc_auth_bypass_rce` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/cisco_fmc_auth_bypass_rce.yaral) | — | — |
| `citrix_netscaler_auth_bypass` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/citrix_netscaler_auth_bypass.yaral) | — | — |
| `f5_bigip_privileged_api_abuse` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/f5_bigip_privileged_api_abuse.yaral) | — | — |
| `fortinet_cw_acd_rce` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/fortinet_cw_acd_rce.yaral) | — | — |
| `ivanti_connect_secure_chain` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/ivanti_connect_secure_chain.yaral) | — | — |
| `mitel_micollab_mivb_exploit` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/mitel_micollab_mivb_exploit.yaral) | — | — |
| `panos_globalprotect_auth_bypass` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/panos_globalprotect_auth_bypass.yaral) | — | — |
| `sonicwall_sma1000_rest_api_auth_bypass` | `edge-vpn` | SIEM Only | [YARA-L](google-secops-yaral/edge-vpn/sonicwall_sma1000_rest_api_auth_bypass.yaral) | — | — |
| `email_suspicious_inbox_forwarding_or_hide_rule` | `email-collaboration` | SIEM Only | [YARA-L](google-secops-yaral/email-collaboration/email_suspicious_inbox_forwarding_or_hide_rule.yaral) | — | — |
| `email_dmarc_spf_dkim_spoofing_delivered` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_dmarc_spf_dkim_spoofing_delivered.yaral) | — | — |
| `email_gateway_attachment_macro_or_iso_delivered` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_gateway_attachment_macro_or_iso_delivered.yaral) | — | — |
| `email_mailbox_access_or_send_burst` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_mailbox_access_or_send_burst.yaral) | — | — |
| `email_mailbox_delegation_granted` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_mailbox_delegation_granted.yaral) | — | — |
| `email_mass_internal_phishing_send_spike` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_mass_internal_phishing_send_spike.yaral) | — | — |
| `email_oauth_mail_read_app_authorized` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_oauth_mail_read_app_authorized.yaral) | — | — |
| `email_outlook_spawning_script_interpreter` | `email-security` | SIEM + EDR | [YARA-L](google-secops-yaral/email-security/email_outlook_spawning_script_interpreter.yaral) | [CQL](crowdstrike-cql/email-security/email_outlook_spawning_script_interpreter.cql) | [S1](sentinelone-dv/email-security/email_outlook_spawning_script_interpreter.s1ql) |
| `email_quarantine_release_by_compromised_user` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_quarantine_release_by_compromised_user.yaral) | — | — |
| `email_suspicious_inbox_forwarding_or_hide_rule` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_suspicious_inbox_forwarding_or_hide_rule.yaral) | — | — |
| `email_transport_rule_bypass_spam_filter` | `email-security` | SIEM Only | [YARA-L](google-secops-yaral/email-security/email_transport_rule_bypass_spam_filter.yaral) | — | — |
| `cicd_package_manager_spawning_shell_or_exfil` | `enterprise-apps` | SIEM + EDR | [YARA-L](google-secops-yaral/enterprise-apps/cicd_package_manager_spawning_shell_or_exfil.yaral) | [CQL](crowdstrike-cql/enterprise-apps/cicd_package_manager_spawning_shell_or_exfil.cql) | [S1](sentinelone-dv/enterprise-apps/cicd_package_manager_spawning_shell_or_exfil.s1ql) |
| `sap_netweaver_signature_bypass` | `enterprise-apps` | SIEM + EDR | [YARA-L](google-secops-yaral/enterprise-apps/sap_netweaver_signature_bypass.yaral) | [CQL](crowdstrike-cql/enterprise-apps/sap_netweaver_signature_bypass.cql) | [S1](sentinelone-dv/enterprise-apps/sap_netweaver_signature_bypass.s1ql) |
| `sharepoint_toolshell_webshell` | `enterprise-apps` | SIEM + EDR | [YARA-L](google-secops-yaral/enterprise-apps/sharepoint_toolshell_webshell.yaral) | [CQL](crowdstrike-cql/enterprise-apps/sharepoint_toolshell_webshell.cql) | [S1](sentinelone-dv/enterprise-apps/sharepoint_toolshell_webshell.s1ql) |
| `veeam_spc_auth_bypass` | `enterprise-apps` | SIEM + EDR | [YARA-L](google-secops-yaral/enterprise-apps/veeam_spc_auth_bypass.yaral) | [CQL](crowdstrike-cql/enterprise-apps/veeam_spc_auth_bypass.cql) | [S1](sentinelone-dv/enterprise-apps/veeam_spc_auth_bypass.s1ql) |
| `idp_ad_dcsync_replication_request` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_ad_dcsync_replication_request.yaral) | — | — |
| `idp_ad_domain_admin_group_addition` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_ad_domain_admin_group_addition.yaral) | — | — |
| `idp_ad_kerberoasting_rc4_tgs_burst` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_ad_kerberoasting_rc4_tgs_burst.yaral) | — | — |
| `idp_brute_force_single_account_lockout` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_brute_force_single_account_lockout.yaral) | — | — |
| `idp_conditional_access_policy_modified` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_conditional_access_policy_modified.yaral) | — | — |
| `idp_impossible_travel_or_anomalous_asn` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_impossible_travel_or_anomalous_asn.yaral) | — | — |
| `idp_mfa_method_removed_or_disabled` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_mfa_method_removed_or_disabled.yaral) | — | — |
| `idp_multi_country_anomalous_login` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_multi_country_anomalous_login.yaral) | — | — |
| `idp_new_federation_or_sso_provider_added` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_new_federation_or_sso_provider_added.yaral) | — | — |
| `idp_password_spray_followed_by_success` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_password_spray_followed_by_success.yaral) | — | — |
| `idp_privileged_role_or_oauth_app_consent` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/idp_privileged_role_or_oauth_app_consent.yaral) | — | — |
| `ping_identity_pingam_disallowed_inputs` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/ping_identity_pingam_disallowed_inputs.yaral) | — | — |
| `vishing_oauth_aitm_token_theft` | `identity-saas` | SIEM Only | [YARA-L](google-secops-yaral/identity-saas/vishing_oauth_aitm_token_theft.yaral) | — | — |
| `linux_auditd_or_history_log_tamper` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_auditd_or_history_log_tamper.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_auditd_or_history_log_tamper.cql) | [S1](sentinelone-dv/linux-macos/linux_auditd_or_history_log_tamper.s1ql) |
| `linux_cron_persistence_modification` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_cron_persistence_modification.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_cron_persistence_modification.cql) | [S1](sentinelone-dv/linux-macos/linux_cron_persistence_modification.s1ql) |
| `linux_curl_wget_pipe_to_shell` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_curl_wget_pipe_to_shell.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_curl_wget_pipe_to_shell.cql) | [S1](sentinelone-dv/linux-macos/linux_curl_wget_pipe_to_shell.s1ql) |
| `linux_kernel_module_load_insmod` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_kernel_module_load_insmod.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_kernel_module_load_insmod.cql) | [S1](sentinelone-dv/linux-macos/linux_kernel_module_load_insmod.s1ql) |
| `linux_ld_preload_hijacking` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_ld_preload_hijacking.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_ld_preload_hijacking.cql) | [S1](sentinelone-dv/linux-macos/linux_ld_preload_hijacking.s1ql) |
| `linux_passwd_shadow_credential_access` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_passwd_shadow_credential_access.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_passwd_shadow_credential_access.cql) | [S1](sentinelone-dv/linux-macos/linux_passwd_shadow_credential_access.s1ql) |
| `linux_reverse_shell_or_tmp_execution` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_reverse_shell_or_tmp_execution.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_reverse_shell_or_tmp_execution.cql) | [S1](sentinelone-dv/linux-macos/linux_reverse_shell_or_tmp_execution.s1ql) |
| `linux_ssh_authorized_keys_tamper` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_ssh_authorized_keys_tamper.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_ssh_authorized_keys_tamper.cql) | [S1](sentinelone-dv/linux-macos/linux_ssh_authorized_keys_tamper.s1ql) |
| `linux_sudo_suid_privilege_escalation` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/linux_sudo_suid_privilege_escalation.yaral) | [CQL](crowdstrike-cql/linux-macos/linux_sudo_suid_privilege_escalation.cql) | [S1](sentinelone-dv/linux-macos/linux_sudo_suid_privilege_escalation.s1ql) |
| `macos_launchagent_launchdaemon_persistence` | `linux-macos` | SIEM + EDR | [YARA-L](google-secops-yaral/linux-macos/macos_launchagent_launchdaemon_persistence.yaral) | [CQL](crowdstrike-cql/linux-macos/macos_launchagent_launchdaemon_persistence.cql) | [S1](sentinelone-dv/linux-macos/macos_launchagent_launchdaemon_persistence.s1ql) |
| `dns_tunneling_or_high_entropy_dga` | `network-dns-proxy` | SIEM Only | [YARA-L](google-secops-yaral/network-dns-proxy/dns_tunneling_or_high_entropy_dga.yaral) | — | — |
| `firewall_internal_lateral_scan_smb_rdp_winrm` | `network-dns-proxy` | SIEM Only | [YARA-L](google-secops-yaral/network-dns-proxy/firewall_internal_lateral_scan_smb_rdp_winrm.yaral) | — | — |
| `proxy_executable_download_raw_ip_or_uncommon_tld` | `network-dns-proxy` | SIEM Only | [YARA-L](google-secops-yaral/network-dns-proxy/proxy_executable_download_raw_ip_or_uncommon_tld.yaral) | — | — |
| `fw_icmp_tunneling_high_byte_volume` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_icmp_tunneling_high_byte_volume.yaral) | — | — |
| `fw_inbound_rdp_smb_exposed_internet` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_inbound_rdp_smb_exposed_internet.yaral) | — | — |
| `fw_internal_lateral_scan_smb_rdp_winrm` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_internal_lateral_scan_smb_rdp_winrm.yaral) | — | — |
| `fw_large_outbound_data_transfer_exfil` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_large_outbound_data_transfer_exfil.yaral) | — | — |
| `fw_outbound_irc_or_telnet_legacy_c2` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_outbound_irc_or_telnet_legacy_c2.yaral) | — | — |
| `fw_outbound_nonstandard_port_c2` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_outbound_nonstandard_port_c2.yaral) | — | — |
| `fw_outbound_ssh_scp_from_workstation` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_outbound_ssh_scp_from_workstation.yaral) | — | — |
| `fw_outbound_tor_or_anonymizer_port` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_outbound_tor_or_anonymizer_port.yaral) | — | — |
| `fw_periodic_beaconing_outbound_ip` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_periodic_beaconing_outbound_ip.yaral) | — | — |
| `fw_policy_or_rule_deleted_disabled` | `network-firewall` | SIEM Only | [YARA-L](google-secops-yaral/network-firewall/fw_policy_or_rule_deleted_disabled.yaral) | — | — |
| `vpn_admin_config_change_from_external_ip` | `vpn-remote-access` | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_admin_config_change_from_external_ip.yaral) | — | — |
| `vpn_appliance_crash_followed_by_egress` | `vpn-remote-access` | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_appliance_crash_followed_by_egress.yaral) | — | — |
| `vpn_brute_force_auth_failures_burst` | `vpn-remote-access` | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_brute_force_auth_failures_burst.yaral) | — | — |
| `vpn_impossible_travel_concurrent_sessions` | `vpn-remote-access` | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_impossible_travel_concurrent_sessions.yaral) | — | — |
| `vpn_local_admin_account_created_on_gateway` | `vpn-remote-access` | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_local_admin_account_created_on_gateway.yaral) | — | — |
| `vpn_login_without_correlated_idp_mfa` | `vpn-remote-access` | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_login_without_correlated_idp_mfa.yaral) | — | — |
| `vpn_rdp_tunneling_chisel_ligolo_plink` | `vpn-remote-access` | SIEM + EDR | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_rdp_tunneling_chisel_ligolo_plink.yaral) | [CQL](crowdstrike-cql/vpn-remote-access/vpn_rdp_tunneling_chisel_ligolo_plink.cql) | [S1](sentinelone-dv/vpn-remote-access/vpn_rdp_tunneling_chisel_ligolo_plink.s1ql) |
| `vpn_session_from_hosting_or_tor_asn` | `vpn-remote-access` | SIEM Only | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_session_from_hosting_or_tor_asn.yaral) | — | — |
| `vpn_ssh_tunnel_or_port_forward_utility` | `vpn-remote-access` | SIEM + EDR | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_ssh_tunnel_or_port_forward_utility.yaral) | [CQL](crowdstrike-cql/vpn-remote-access/vpn_ssh_tunnel_or_port_forward_utility.cql) | [S1](sentinelone-dv/vpn-remote-access/vpn_ssh_tunnel_or_port_forward_utility.s1ql) |
| `vpn_unapproved_rmm_post_vpn_lateral` | `vpn-remote-access` | SIEM + EDR | [YARA-L](google-secops-yaral/vpn-remote-access/vpn_unapproved_rmm_post_vpn_lateral.yaral) | [CQL](crowdstrike-cql/vpn-remote-access/vpn_unapproved_rmm_post_vpn_lateral.cql) | [S1](sentinelone-dv/vpn-remote-access/vpn_unapproved_rmm_post_vpn_lateral.s1ql) |
| `waf_admin_endpoint_external_scan` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_admin_endpoint_external_scan.yaral) | — | — |
| `waf_api_rate_limit_or_403_spike` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_api_rate_limit_or_403_spike.yaral) | — | — |
| `waf_http_smuggling_or_cl_te_anomaly` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_http_smuggling_or_cl_te_anomaly.yaral) | — | — |
| `waf_path_traversal_lfi_attempt` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_path_traversal_lfi_attempt.yaral) | — | — |
| `waf_policy_mode_changed_to_detect_only` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_policy_mode_changed_to_detect_only.yaral) | — | — |
| `waf_rce_jndi_or_ssti_payload` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_rce_jndi_or_ssti_payload.yaral) | — | — |
| `waf_scanner_user_agent_burst` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_scanner_user_agent_burst.yaral) | — | — |
| `waf_sql_injection_probe_allowed_or_burst` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_sql_injection_probe_allowed_or_burst.yaral) | — | — |
| `waf_ssrf_cloud_metadata_169_254_probe` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_ssrf_cloud_metadata_169_254_probe.yaral) | — | — |
| `waf_webshell_access_pattern` | `waf-load-balancer` | SIEM Only | [YARA-L](google-secops-yaral/waf-load-balancer/waf_webshell_access_pattern.yaral) | — | — |
| `proxy_access_to_pastebin_or_anonymous_file_share` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_access_to_pastebin_or_anonymous_file_share.yaral) | — | — |
| `proxy_cryptomining_pool_domain_access` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_cryptomining_pool_domain_access.yaral) | — | — |
| `proxy_executable_download_raw_ip` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_executable_download_raw_ip.yaral) | — | — |
| `proxy_high_volume_http_post_exfil` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_high_volume_http_post_exfil.yaral) | — | — |
| `proxy_http_connect_tunneling_nonstandard_port` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_http_connect_tunneling_nonstandard_port.yaral) | — | — |
| `proxy_script_or_archive_download_from_cloud_storage` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_script_or_archive_download_from_cloud_storage.yaral) | — | — |
| `proxy_ssl_tls_inspection_bypass_or_self_signed` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_ssl_tls_inspection_bypass_or_self_signed.yaral) | — | — |
| `proxy_suspicious_user_agent_curl_python_powershell` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_suspicious_user_agent_curl_python_powershell.yaral) | — | — |
| `proxy_telegram_or_discord_webhook_c2` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_telegram_or_discord_webhook_c2.yaral) | — | — |
| `proxy_uncommon_risky_tld_access` | `web-proxy` | SIEM Only | [YARA-L](google-secops-yaral/web-proxy/proxy_uncommon_risky_tld_access.yaral) | — | — |
| `byovd_edr_killer_driver_load_user_path` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/byovd_edr_killer_driver_load_user_path.yaral) | [CQL](crowdstrike-cql/windows-endpoint/byovd_edr_killer_driver_load_user_path.cql) | [S1](sentinelone-dv/windows-endpoint/byovd_edr_killer_driver_load_user_path.s1ql) |
| `clickfix_fake_captcha_shell_execution` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/clickfix_fake_captcha_shell_execution.yaral) | [CQL](crowdstrike-cql/windows-endpoint/clickfix_fake_captcha_shell_execution.cql) | [S1](sentinelone-dv/windows-endpoint/clickfix_fake_captcha_shell_execution.s1ql) |
| `infostealer_browser_cookie_cred_access` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/infostealer_browser_cookie_cred_access.yaral) | [CQL](crowdstrike-cql/windows-endpoint/infostealer_browser_cookie_cred_access.cql) | [S1](sentinelone-dv/windows-endpoint/infostealer_browser_cookie_cred_access.s1ql) |
| `ransomware_recovery_denial_or_kerberoasting` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/ransomware_recovery_denial_or_kerberoasting.yaral) | [CQL](crowdstrike-cql/windows-endpoint/ransomware_recovery_denial_or_kerberoasting.cql) | [S1](sentinelone-dv/windows-endpoint/ransomware_recovery_denial_or_kerberoasting.s1ql) |
| `rmm_tool_user_path_execution` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/rmm_tool_user_path_execution.yaral) | [CQL](crowdstrike-cql/windows-endpoint/rmm_tool_user_path_execution.cql) | [S1](sentinelone-dv/windows-endpoint/rmm_tool_user_path_execution.s1ql) |
| `win_audit_log_cleared_wevtutil` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_audit_log_cleared_wevtutil.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_audit_log_cleared_wevtutil.cql) | [S1](sentinelone-dv/windows-endpoint/win_audit_log_cleared_wevtutil.s1ql) |
| `win_defender_or_security_service_tamper` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_defender_or_security_service_tamper.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_defender_or_security_service_tamper.cql) | [S1](sentinelone-dv/windows-endpoint/win_defender_or_security_service_tamper.s1ql) |
| `win_lolbin_certutil_bitsadmin_download` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_lolbin_certutil_bitsadmin_download.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_lolbin_certutil_bitsadmin_download.cql) | [S1](sentinelone-dv/windows-endpoint/win_lolbin_certutil_bitsadmin_download.s1ql) |
| `win_lsass_credential_dump_access` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_lsass_credential_dump_access.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_lsass_credential_dump_access.cql) | [S1](sentinelone-dv/windows-endpoint/win_lsass_credential_dump_access.s1ql) |
| `win_mshta_rundll32_regsvr32_proxy_exec` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_mshta_rundll32_regsvr32_proxy_exec.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_mshta_rundll32_regsvr32_proxy_exec.cql) | [S1](sentinelone-dv/windows-endpoint/win_mshta_rundll32_regsvr32_proxy_exec.s1ql) |
| `win_registry_run_key_modification` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_registry_run_key_modification.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_registry_run_key_modification.cql) | [S1](sentinelone-dv/windows-endpoint/win_registry_run_key_modification.s1ql) |
| `win_sam_system_ntds_hive_dump` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_sam_system_ntds_hive_dump.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_sam_system_ntds_hive_dump.cql) | [S1](sentinelone-dv/windows-endpoint/win_sam_system_ntds_hive_dump.s1ql) |
| `win_scheduled_task_or_service_persistence` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_scheduled_task_or_service_persistence.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_scheduled_task_or_service_persistence.cql) | [S1](sentinelone-dv/windows-endpoint/win_scheduled_task_or_service_persistence.s1ql) |
| `win_suspicious_encoded_powershell` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_suspicious_encoded_powershell.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_suspicious_encoded_powershell.cql) | [S1](sentinelone-dv/windows-endpoint/win_suspicious_encoded_powershell.s1ql) |
| `win_wmi_event_subscription_persistence` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/win_wmi_event_subscription_persistence.yaral) | [CQL](crowdstrike-cql/windows-endpoint/win_wmi_event_subscription_persistence.cql) | [S1](sentinelone-dv/windows-endpoint/win_wmi_event_subscription_persistence.s1ql) |
| `windows_clfs_blf_lpe` | `windows-endpoint` | SIEM + EDR | [YARA-L](google-secops-yaral/windows-endpoint/windows_clfs_blf_lpe.yaral) | [CQL](crowdstrike-cql/windows-endpoint/windows_clfs_blf_lpe.cql) | [S1](sentinelone-dv/windows-endpoint/windows_clfs_blf_lpe.s1ql) |
