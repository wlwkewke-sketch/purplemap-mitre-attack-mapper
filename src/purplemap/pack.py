"""Bundled mapping pack: a small curated set of Enterprise ATT&CK techniques.

Each entry gives the technique name, scoring keywords (phrase, weight), the
log sources that should show the activity, Sigma-style category hints to
search a rules repo with (plain words, not rule names or IDs), a detection
suggestion, and a note on how to check the detection works.
Detection text names concrete sources (Windows Security and Sysmon event IDs,
CloudTrail event names) instead of invented rule identifiers.

This is a starting pack for common pentest findings, not full matrix
coverage. Techniques outside the pack can still be supplied explicitly in a
finding; they are reported as unverified until a pack entry covers them.
"""

from __future__ import annotations

# Keyword weights: 3 = specific phrase, 2 = strong context, 1 = weak context.
# One weight-1 hit alone stays below the default mapping threshold.
PACK: list[dict] = [
    {
        "id": "T1190",
        "name": "Exploit Public-Facing Application",
        "tactic": "Initial Access",
        "keywords": [
            ("exploit public-facing application", 3),
            ("public-facing application", 3),
            ("vulnerable web application", 2),
            ("web application exploit", 2),
            ("remote code execution", 1),
            ("unpatched", 1),
        ],
        "data_sources": [
            "Web server and application logs (request path and status code)",
            "WAF events for the exploited endpoint",
            "Sysmon 1: web server process spawning a shell or interpreter",
            "Sysmon 3: unexpected outbound connection from the web server process",
            "Windows Security 4688: child process of the web server (if process auditing is on)",
        ],
        "sigma_categories": ["web_request", "process_creation", "network_connection"],
        "detection": (
            "Alert when a web server process spawns a shell or interpreter, or makes an "
            "outbound connection that is not part of its baseline. Correlate a burst of "
            "error responses on one endpoint with the first child process from that server."
        ),
        "validate": (
            "In a lab clone, send a harmless probe request to a test endpoint and confirm "
            "the web log records it. Then confirm the child-process alert fires for a "
            "benign spawned process, such as the interpreter starting a diagnostic command."
        ),
    },
    {
        "id": "T1566.001",
        "name": "Phishing: Spearphishing Attachment",
        "tactic": "Initial Access",
        "keywords": [
            ("spearphishing attachment", 3),
            ("phishing attachment", 3),
            ("malicious attachment", 3),
            ("weaponized document", 2),
            ("malicious document", 2),
        ],
        "data_sources": [
            "Mail gateway logs (sender, attachment name and hash, delivery verdict)",
            "Sysmon 11: attachment file created in Downloads or Temp",
            "Sysmon 1: Office or reader process spawning a shell or script interpreter",
            "Proxy or firewall logs for the follow-on download",
        ],
        "sigma_categories": ["file_creation", "process_creation", "attachment_delivery"],
        "detection": (
            "Alert on Office processes spawning cmd, PowerShell, rundll32, or mshta, and on "
            "executables or scripts created under user profile paths shortly after mail delivery."
        ),
        "validate": (
            "Deliver a benign test attachment with a marker name to a lab mailbox and confirm "
            "the gateway, file-create, and process events all land in the SIEM with the same host."
        ),
    },
    {
        "id": "T1566.002",
        "name": "Phishing: Spearphishing Link",
        "tactic": "Initial Access",
        "keywords": [
            ("spearphishing link", 3),
            ("phishing link", 3),
            ("malicious link", 3),
            ("credential harvesting link", 2),
            ("phishing url", 2),
        ],
        "data_sources": [
            "Mail gateway logs (URL, rewrite and click events)",
            "Sysmon 22: DNS query for the linked domain from the workstation",
            "Proxy logs (host, status, bytes) for the click",
            "Sysmon 1: browser spawning a downloaded file or script",
        ],
        "sigma_categories": ["dns_query", "network_connection", "process_creation"],
        "detection": (
            "Alert on first-seen domains reached seconds after a mail click event on the same "
            "host, and on browser processes spawning scripts or executables."
        ),
        "validate": (
            "Click a lab-internal test link from a mail client in the lab and confirm the "
            "click, DNS, and proxy records can be joined on host and time."
        ),
    },
    {
        "id": "T1059.001",
        "name": "Command and Scripting Interpreter: PowerShell",
        "tactic": "Execution",
        "keywords": [
            ("powershell enc", 3),
            ("encodedcommand", 3),
            ("encoded command", 2),
            ("downloadstring", 2),
            ("invoke-expression", 2),
            ("bypass execution policy", 2),
            ("powershell", 1),
            ("hidden window", 1),
        ],
        "data_sources": [
            "Sysmon 1: ProcessCreate with full command line",
            "Windows Security 4688: process creation (if command-line auditing is on)",
            "PowerShell Operational 4104: Script Block Logging",
            "PowerShell Operational 4103: Pipeline Execution Details (if enabled)",
        ],
        "sigma_categories": ["process_creation", "powershell_script_block"],
        "detection": (
            "Alert on PowerShell with encoded, hidden, or download-style command lines from "
            "non-admin users, and on script blocks containing download, injection, or "
            "credential-access terms. Baseline legitimate admin scripts by path and signer."
        ),
        "validate": (
            "Run a benign encoded Write-Host command in the lab and confirm Sysmon 1 "
            "records the command line and 4104 the decoded script block text, then tune "
            "the alert to ignore the test."
        ),
    },
    {
        "id": "T1059.003",
        "name": "Command and Scripting Interpreter: Windows Command Shell",
        "tactic": "Execution",
        "keywords": [
            ("cmd exe", 2),
            ("windows command shell", 3),
            ("command shell", 2),
            ("cmd c", 2),
        ],
        "data_sources": [
            "Sysmon 1: ProcessCreate with full command line",
            "Windows Security 4688: process creation (if command-line auditing is on)",
        ],
        "sigma_categories": ["process_creation"],
        "detection": (
            "Alert on cmd.exe spawned by Office, browser, or web server processes, and on "
            "cmd.exe running network or discovery commands in sequence."
        ),
        "validate": (
            "Run a benign chain such as cmd.exe /c whoami (a lab account name is your own "
            "test data) and confirm the parent and command line are recorded."
        ),
    },
    {
        "id": "T1204.002",
        "name": "User Execution: Malicious File",
        "tactic": "Execution",
        "keywords": [
            ("user execution", 3),
            ("malicious file executed", 3),
            ("user opened the malicious", 3),
            ("employee clicked", 1),
            ("double-clicked", 1),
        ],
        "data_sources": [
            "Sysmon 1: file opened or launched by explorer.exe",
            "Sysmon 11: the file created before execution",
            "Mail gateway or proxy logs matching the delivery path",
        ],
        "sigma_categories": ["process_creation", "file_creation"],
        "detection": (
            "Alert on executables and scripts launched from Downloads, Temp, or other "
            "user-writable paths, joined to the delivery record for the same file name."
        ),
        "validate": (
            "Place a benign marker executable in a lab Downloads folder, run it, and confirm "
            "the file-create and process-create events share host, path, and time."
        ),
    },
    {
        "id": "T1053.005",
        "name": "Scheduled Task/Job: Scheduled Task",
        "tactic": "Persistence",
        "keywords": [
            ("scheduled task", 3),
            ("task scheduler", 2),
            ("schtasks", 2),
        ],
        "data_sources": [
            "Windows Security 4698: scheduled task created",
            "Windows Security 4702: scheduled task updated",
            "Sysmon 1: schtasks.exe with full command line",
            "Sysmon 12 and 13: registry changes under the TaskCache keys",
        ],
        "sigma_categories": ["scheduled_task_creation", "process_creation"],
        "detection": (
            "Alert on 4698 events for tasks running scripts or binaries from user-writable "
            "paths, and on schtasks.exe run by non-admin users. Review task actions, not "
            "just task names."
        ),
        "validate": (
            "Create a harmless lab task that writes a marker line, and confirm 4698, the "
            "registry events, and the task action details are all searchable."
        ),
    },
    {
        "id": "T1547.001",
        "name": "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder",
        "tactic": "Persistence",
        "keywords": [
            ("registry run key", 3),
            ("run key", 2),
            ("runonce", 2),
            ("startup folder", 2),
            ("currentversion run", 2),
        ],
        "data_sources": [
            "Sysmon 13: registry value set under Run or RunOnce keys",
            "Sysmon 12: registry object added under Run or RunOnce keys",
            "Windows Security 4657: registry value modified (requires a SACL)",
            "Sysmon 11: executable created in the Startup folder",
        ],
        "sigma_categories": ["registry_set", "file_creation"],
        "detection": (
            "Alert on Run and RunOnce values pointing at user-writable paths, unsigned "
            "binaries, or script interpreters. Ignore known-good updaters by signer and path."
        ),
        "validate": (
            "Set a lab Run value pointing at a benign marker script and confirm Sysmon 13 "
            "records the target object, value name, and details."
        ),
    },
    {
        "id": "T1543.003",
        "name": "Create or Modify System Process: Windows Service",
        "tactic": "Persistence",
        "keywords": [
            ("windows service", 1),
            ("new service created", 3),
            ("service created", 2),
            ("sc create", 2),
            ("sc exe create", 3),
        ],
        "data_sources": [
            "System 7045: service installed",
            "Windows Security 4697: service installed",
            "Sysmon 1: sc.exe or services-control tooling with full command line",
        ],
        "sigma_categories": ["service_creation", "process_creation"],
        "detection": (
            "Alert on 7045 or 4697 for services whose binary path is a user-writable "
            "directory, a script interpreter, or a name close to a legitimate service."
        ),
        "validate": (
            "Install a harmless lab service from a lab binary and confirm 7045 records the "
            "service name and binary path, then remove the test service."
        ),
    },
    {
        "id": "T1136.001",
        "name": "Create Account: Local Account",
        "tactic": "Persistence",
        "keywords": [
            ("local account created", 3),
            ("created local user", 3),
            ("new local account", 3),
            ("created a local account", 3),
        ],
        "data_sources": [
            "Windows Security 4720: user account created",
            "Windows Security 4738: user account changed",
            "Windows Security 4722: user account enabled",
        ],
        "sigma_categories": ["account_creation"],
        "detection": (
            "Alert on 4720 on workstations and servers where local account creation is rare, "
            "and join it to any group-membership change for the same account."
        ),
        "validate": (
            "Create a lab local account and confirm 4720 lands with the subject account, "
            "then delete the test account and confirm the removal event too."
        ),
    },
    {
        "id": "T1136.002",
        "name": "Create Account: Domain Account",
        "tactic": "Persistence",
        "keywords": [
            ("domain account created", 3),
            ("created domain user", 3),
            ("new domain account", 3),
            ("created a domain account", 3),
        ],
        "data_sources": [
            "Windows Security 4720 on a domain controller: user account created",
            "Windows Security 4741 on a domain controller: computer account created",
            "Windows Security 4738: user account changed",
        ],
        "sigma_categories": ["account_creation"],
        "detection": (
            "Alert on domain accounts created outside the normal provisioning path, and on "
            "accounts created and added to privileged groups in the same hour."
        ),
        "validate": (
            "Create a lab domain account through the normal admin path and confirm 4720 "
            "shows the creator, so provisioning traffic can be baselined."
        ),
    },
    {
        "id": "T1098",
        "name": "Account Manipulation",
        "tactic": "Persistence",
        "keywords": [
            ("account manipulation", 3),
            ("added to domain admins", 3),
            ("added to enterprise admins", 3),
            ("added to administrators", 2),
            ("domain admins", 1),
        ],
        "data_sources": [
            "Windows Security 4728: member added to a security-enabled global group",
            "Windows Security 4732: member added to a security-enabled local group",
            "Windows Security 4756: member added to a security-enabled universal group",
            "Windows Security 4670: permissions on an object changed",
            "CloudTrail: AttachUserPolicy, AttachRolePolicy, PutUserPolicy, PutRolePolicy",
        ],
        "sigma_categories": ["group_membership_change", "account_change", "cloud_policy_change"],
        "detection": (
            "Alert on additions to Domain Admins, Enterprise Admins, and local Administrators, "
            "and on cloud policy attachments by unusual principals. Keep the subject account "
            "in the alert so the change can be reviewed against a ticket."
        ),
        "validate": (
            "Add a lab account to a lab group and confirm 4728 or 4732 fires with both the "
            "subject and the member account, then remove the test membership."
        ),
    },
    {
        "id": "T1484.001",
        "name": "Domain Policy Modification: Group Policy Modification",
        "tactic": "Persistence",
        "keywords": [
            ("group policy modification", 3),
            ("modified group policy", 3),
            ("gpo modification", 3),
            ("group policy", 1),
            ("sysvol", 1),
        ],
        "data_sources": [
            "Windows Security 5145: network share object accessed on SYSVOL (requires auditing)",
            "Windows Security 4663: object accessed on GPO files (requires a SACL)",
            "Sysmon 11: file created or modified under SYSVOL GPO paths",
        ],
        "sigma_categories": ["file_creation", "share_object_access"],
        "detection": (
            "Alert on writes to SYSVOL GPO script and policy folders by non-GPO-admin "
            "accounts, and on new files in SYSVOL scripts folders. Group Policy changes are "
            "rare and ticketable, so alert volume should stay low."
        ),
        "validate": (
            "Edit a harmless lab GPO setting and confirm the SYSVOL file events appear "
            "with the editing account, then revert the lab change."
        ),
    },
    {
        "id": "T1068",
        "name": "Exploitation for Privilege Escalation",
        "tactic": "Privilege Escalation",
        "keywords": [
            ("privilege escalation exploit", 3),
            ("kernel exploit", 3),
            ("local privilege escalation", 2),
            ("exploitation for privilege escalation", 3),
            ("lpe exploit", 3),
        ],
        "data_sources": [
            "Sysmon 6: DriverLoad of a known-vulnerable signed driver (the BYOVD "
            "escalation path; a driver load alone is not exploitation)",
            "Sysmon 1: elevated process spawned from a standard-user session",
            "System crash and bugcheck events around the attempt (availability signal)",
            "Patch and vulnerability records for the host (exposure signal, not behaviour)",
        ],
        "sigma_categories": ["process_creation", "driver_load"],
        "detection": (
            "Behavioural rules for privilege escalation are weak on their own. Alert on the "
            "combination of a standard user spawning elevated processes, loading unusual "
            "drivers, or touching token-related objects, and keep patch level in the alert "
            "context for review."
        ),
        "validate": (
            "Confirm in the lab that standard-user and admin process trees are both "
            "recorded with integrity level context available, so an elevated child stands out."
        ),
    },
    {
        "id": "T1078",
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "keywords": [
            ("valid accounts", 3),
            ("valid account used", 3),
            ("compromised account", 1),
            ("stolen credentials used to log on", 3),
            ("used stolen credentials", 3),
            ("legitimate credentials", 2),
            ("valid credentials", 2),
        ],
        "data_sources": [
            "Windows Security 4624: logon success (note Logon Type)",
            "Windows Security 4625 followed by 4624 for the same account: failures then success",
            "Windows Security 4672: special privileges logon for admin accounts",
            "VPN and cloud sign-in logs for remote valid-account use",
        ],
        "sigma_categories": ["logon_success", "logon_failure_correlation"],
        "detection": (
            "Alert on valid-account logons from new source IPs or hosts, at unusual hours, "
            "and after a failure burst for the same account. The account name alone is not "
            "the signal; the source and sequence are."
        ),
        "validate": (
            "Log on to a lab host from a new lab source and confirm the 4624 records source "
            "address and logon type, then check the failure-burst rule with test failures."
        ),
    },
    {
        "id": "T1078.002",
        "name": "Valid Accounts: Domain Accounts",
        "tactic": "Persistence",
        "keywords": [
            ("compromised domain account", 3),
            ("stolen domain credentials", 3),
            ("domain admin account used", 3),
            ("domain account takeover", 3),
        ],
        "data_sources": [
            "Windows Security 4624 on the target host (domain account, Logon Type 3 or 10)",
            "Windows Security 4776: credential validation (NTLM)",
            "Windows Security 4768 and 4769: Kerberos ticket requests",
            "Domain controller Security logs for the same account and time window",
        ],
        "sigma_categories": ["logon_success", "kerberos_ticket_request"],
        "detection": (
            "Alert on domain accounts authenticating from hosts they do not normally use, "
            "especially interactive or remote-desktop logons to servers."
        ),
        "validate": (
            "Authenticate from a lab host with a lab domain account and confirm the target "
            "4624 and the validating 4776 or ticket events join on account and time."
        ),
    },
    {
        "id": "T1078.003",
        "name": "Valid Accounts: Local Accounts",
        "tactic": "Persistence",
        "keywords": [
            ("compromised local account", 3),
            ("reused local administrator password", 3),
            ("local admin credentials reused", 3),
            ("local administrator password reused", 3),
        ],
        "data_sources": [
            "Windows Security 4624 Type 3: network logon with a local account",
            "Windows Security 4625: local account failures across many hosts",
            "Windows Security 4648: logon with explicit credentials",
        ],
        "sigma_categories": ["logon_success", "logon_failure"],
        "detection": (
            "Alert on the same local account logging on to many hosts in a short window. "
            "That pattern points at a shared local password being reused, which is the "
            "fix as much as the detection."
        ),
        "validate": (
            "Use a lab local account on two lab hosts and confirm both 4624 events carry the "
            "source workstation name so the fan-out view can be built."
        ),
    },
    {
        "id": "T1078.004",
        "name": "Valid Accounts: Cloud Accounts",
        "tactic": "Initial Access",
        "keywords": [
            ("compromised cloud account", 3),
            ("stolen cloud credentials", 3),
            ("cloud account takeover", 3),
            ("cloud credentials used", 2),
        ],
        "data_sources": [
            "CloudTrail: ConsoleLogin events and error fields",
            "CloudTrail: AssumeRole calls from new source IPs",
            "CloudTrail: CreateAccessKey, CreateLoginProfile, AttachUserPolicy "
            "(persistence after access)",
            "Identity provider sign-in logs for federated cloud accounts",
        ],
        "sigma_categories": ["cloud_console_login", "cloud_policy_change"],
        "detection": (
            "Alert on cloud console logins and API use from new source IPs, countries, or "
            "user agents for an established principal, and on credential creation soon "
            "after a first-seen source appears."
        ),
        "validate": (
            "Sign in to a lab cloud account from a lab host and confirm ConsoleLogin records "
            "source IP and client details, then test the new-source rule with a second lab source."
        ),
    },
    {
        "id": "T1110.001",
        "name": "Brute Force: Password Guessing",
        "tactic": "Credential Access",
        "keywords": [
            ("password guessing", 3),
            ("guessed the password", 3),
            ("single account brute force", 3),
            ("brute force login", 2),
        ],
        "data_sources": [
            "Windows Security 4625: logon failure, repeated for one account",
            "Windows Security 4771: Kerberos pre-authentication failed",
            "Windows Security 4740: user account locked out",
            "Web and VPN authentication logs for the same account",
        ],
        "sigma_categories": ["logon_failure", "account_lockout"],
        "detection": (
            "Alert on many 4625 or 4771 failures for one account from one source, then treat "
            "a success inside the window as the priority case for review."
        ),
        "validate": (
            "Generate a few lab logon failures for a lab account and confirm 4625 records "
            "source address and account name cleanly, then clear the test lockout risk."
        ),
    },
    {
        "id": "T1110.003",
        "name": "Brute Force: Password Spraying",
        "tactic": "Credential Access",
        "keywords": [
            ("password spraying", 3),
            ("password spray", 3),
            ("sprayed passwords", 3),
        ],
        "data_sources": [
            "Windows Security 4625: failures spread across many accounts from one source",
            "Windows Security 4776: NTLM credential validation failures",
            "Windows Security 4771: Kerberos pre-authentication failures",
            "VPN, webmail, and cloud sign-in logs (one or two tries per account)",
        ],
        "sigma_categories": ["logon_failure", "password_spray_correlation"],
        "detection": (
            "Alert when one source fails against many distinct accounts in a short window, "
            "even at one try per account. Per-account thresholds miss this pattern by design."
        ),
        "validate": (
            "From a lab host, attempt lab-account failures for several lab accounts and "
            "confirm the SIEM can group by source IP across accounts and services."
        ),
    },
    {
        "id": "T1110.004",
        "name": "Brute Force: Credential Stuffing",
        "tactic": "Credential Access",
        "keywords": [
            ("credential stuffing", 3),
            ("credentials stuffing", 3),
            ("stuffed credentials", 3),
        ],
        "data_sources": [
            "Web application authentication logs (failures by source and rate)",
            "Windows Security 4625 from many sources against one or few accounts",
            "VPN and cloud sign-in logs with distributed failure volume",
            "WAF events for automated login-endpoint traffic",
        ],
        "sigma_categories": ["logon_failure", "web_login_failure_correlation"],
        "detection": (
            "Alert on login-endpoint failure rates that are high in aggregate even when "
            "spread across sources, and on successes that follow a stuffing-shaped burst "
            "from the same source population."
        ),
        "validate": (
            "Replay a small lab login-failure burst against a test app and confirm the "
            "aggregate-by-endpoint view works without per-account tuning."
        ),
    },
    {
        "id": "T1552.001",
        "name": "Unsecured Credentials: Credentials In Files",
        "tactic": "Credential Access",
        "keywords": [
            ("credentials in files", 3),
            ("plaintext password in file", 3),
            ("credentials stored in a file", 3),
            ("passwords in scripts", 2),
            ("gpp password", 3),
            ("unattend xml", 3),
        ],
        "data_sources": [
            "Sysmon 11: credential-like files created on shares or endpoints",
            "Windows Security 4663: access to files holding secrets (requires a SACL)",
            "Source and config scanning results for the same paths",
            "Sysmon 1: processes launched with credential-file paths on the command line",
        ],
        "sigma_categories": ["file_creation", "file_access"],
        "detection": (
            "Log-based detection is weak here; the reliable control is scanning file "
            "shares, repos, and images for secret patterns and alerting on new matches. "
            "Alert on bulk reads of known secret-bearing paths as a secondary signal."
        ),
        "validate": (
            "Plant a lab-only marker secret file (not a real credential) on a lab share "
            "and confirm the scanner and the file-access events both find it."
        ),
    },
    {
        "id": "T1552.004",
        "name": "Unsecured Credentials: Private Keys",
        "tactic": "Credential Access",
        "keywords": [
            ("private key exposed", 3),
            ("unprotected private key", 3),
            ("private key in repository", 3),
            ("private key file", 3),
            ("exposed private key", 3),
            ("private keys were exposed", 3),
        ],
        "data_sources": [
            "Code and artifact scanning for key material (primary signal)",
            "Sysmon 11: key files copied to unusual locations",
            "Windows Security 4663: reads of key files (requires a SACL)",
            "CloudTrail: use of credentials derived from exposed keys (for cloud keys)",
        ],
        "sigma_categories": ["file_creation", "sensitive_file_access"],
        "detection": (
            "Scan repos, shares, and build artifacts for private key blocks and alert on "
            "new matches. In logs, alert on reads of key files by unusual processes."
        ),
        "validate": (
            "Commit a throwaway key made in the lab (never a real one) to a lab-only repo "
            "and confirm the scanner flags it, then delete the lab repo."
        ),
    },
    {
        "id": "T1552.005",
        "name": "Unsecured Credentials: Cloud Instance Metadata Credentials",
        "tactic": "Credential Access",
        "keywords": [
            ("instance metadata", 3),
            ("metadata credentials", 3),
            ("169.254.169.254", 3),
            ("imds credentials", 3),
            ("imds", 2),
        ],
        "data_sources": [
            "CloudTrail: API calls made with instance-role credentials from outside the instance",
            "Host logs from SSRF-prone applications showing calls to the metadata address",
            "Web logs for SSRF-shaped requests followed by metadata-path requests",
        ],
        "sigma_categories": ["cloud_api_from_unusual_source", "web_request"],
        "detection": (
            "Alert on instance-role credentials used from non-instance source IPs, and on "
            "application logs showing metadata-address requests. Enforce IMDSv2-style "
            "hop limits where the platform supports them."
        ),
        "validate": (
            "From a lab instance, confirm the metadata service answers only with the "
            "required token flow, and test the alert by using lab role credentials from a lab host."
        ),
    },
    {
        "id": "T1003.001",
        "name": "OS Credential Dumping: LSASS Memory",
        "tactic": "Credential Access",
        "keywords": [
            ("lsass", 3),
            ("mimikatz", 3),
            ("sekurlsa", 3),
            ("credential dumping", 2),
            ("dumped lsass", 3),
        ],
        "data_sources": [
            "Sysmon 10: ProcessAccess to lsass.exe with access rights such as 0x1010 or 0x1410",
            "Sysmon 1: credential theft tooling on the command line",
            "Sysmon 7: image loads into sensitive processes (for injection-style dumps)",
            "Windows Security 4688: process creation (if auditing is on)",
        ],
        "sigma_categories": ["process_access", "process_creation"],
        "detection": (
            "Alert on non-system processes opening lsass.exe with VM-read style access "
            "rights. Exclude the known backup and security products by signer, then treat "
            "the rest as high priority."
        ),
        "validate": (
            "In the lab, open a handle to a lab process with read rights and confirm "
            "Sysmon 10 records GrantedAccess, then re-check the lsass rule exclusions."
        ),
    },
    {
        "id": "T1003.002",
        "name": "OS Credential Dumping: Security Account Manager",
        "tactic": "Credential Access",
        "keywords": [
            ("sam database", 3),
            ("sam hive", 3),
            ("sam and system hives", 3),
            ("security account manager", 3),
            ("hashdump", 2),
        ],
        "data_sources": [
            "Sysmon 1: reg save of the SAM hive, or volume shadow copy commands",
            "Windows Security 4663: access to the SAM hive file (requires a SACL)",
            "Sysmon 11: dumped hive files created in user-writable paths",
        ],
        "sigma_categories": ["process_creation", "process_access", "file_creation"],
        "detection": (
            "Alert on registry hive saves for SAM and SYSTEM, shadow-copy creation "
            "followed by file access in Temp, and credential-path reads by interactive tools."
        ),
        "validate": (
            "In the lab, save a harmless lab registry key hive and confirm Sysmon 1 "
            "records the full command line for the rule to match on shape."
        ),
    },
    {
        "id": "T1003.003",
        "name": "OS Credential Dumping: NTDS",
        "tactic": "Credential Access",
        "keywords": [
            ("ntds dit", 3),
            ("domain controller credential database", 3),
            ("shadow copy of ntds", 3),
            ("ntds", 1),
        ],
        "data_sources": [
            "Sysmon 1: vssadmin or ntdsutil commands touching NTDS paths",
            "Sysmon 11: copies of the NTDS database file created by a non-system process",
            "Windows Security 4663: access to the NTDS database file (requires a SACL)",
            "Windows Security 4672 context: interactive admin logon on the domain controller",
        ],
        "sigma_categories": ["process_creation", "file_creation"],
        "detection": (
            "Alert on any non-installer process reading or copying the NTDS database, "
            "and on shadow-copy creation on domain controllers outside change windows."
        ),
        "validate": (
            "Confirm the lab domain controller records Sysmon 1 for backup tooling, then "
            "check that a manual copy attempt shape alerts without touching real data."
        ),
    },
    {
        "id": "T1003.006",
        "name": "OS Credential Dumping: DCSync",
        "tactic": "Credential Access",
        "keywords": [
            ("dcsync", 3),
            ("ds replication get changes", 3),
            ("replication rights abuse", 2),
        ],
        "data_sources": [
            "Windows Security 4662: directory service object access with replication rights",
            "Sysmon 1: replication or credential tooling on the command line",
        ],
        "sigma_categories": ["directory_service_access", "process_creation"],
        "detection": (
            "Alert on 4662 events showing DS-Replication-Get-Changes style access by "
            "accounts that are not replication principals. This is low volume and usually "
            "high signal."
        ),
        "validate": (
            "Perform a lab replication request with a lab account that lacks replication "
            "rights and confirm the 4662 shape the rule needs is present in test logs."
        ),
    },
    {
        "id": "T1558.001",
        "name": "Steal or Forge Kerberos Tickets: Golden Ticket",
        "tactic": "Credential Access",
        "keywords": [
            ("golden ticket", 3),
        ],
        "data_sources": [
            "Windows Security 4768: ticket-granting ticket requests with anomalous lifetime",
            "Windows Security 4769: service tickets that do not match a prior 4768",
            "Windows Security 4624: logons with forged tickets and no matching request",
            "Domain controller logs for krbtgt account use",
        ],
        "sigma_categories": ["kerberos_ticket_request"],
        "detection": (
            "Alert on very long ticket lifetimes, tickets presented without a matching "
            "issuance event, and krbtgt-related anomalies. Ticket lifetime rules need a "
            "baseline first; domain policies set the normal ceiling."
        ),
        "validate": (
            "Check lab domain policy ticket lifetimes and confirm a normal lab TGT request "
            "records lifetime details, so the long-lifetime rule has a known baseline."
        ),
    },
    {
        "id": "T1558.002",
        "name": "Steal or Forge Kerberos Tickets: Silver Ticket",
        "tactic": "Credential Access",
        "keywords": [
            ("silver ticket", 3),
        ],
        "data_sources": [
            "Windows Security 4624: logon success on a service host",
            "Absence of a matching 4769 on the domain controller for the same window",
        ],
        "sigma_categories": ["logon_success", "kerberos_ticket_request"],
        "detection": (
            "Alert on service logons that cannot be joined to a ticket issuance event on "
            "the controller. Expect tuning work: service-account baselines come first."
        ),
        "validate": (
            "Join a lab service logon to its 4769 record and confirm the join keys "
            "(account, time, workstation) are present before enabling the gap rule."
        ),
    },
    {
        "id": "T1558.003",
        "name": "Steal or Forge Kerberos Tickets: Kerberoasting",
        "tactic": "Credential Access",
        "keywords": [
            ("kerberoasting", 3),
            ("kerberoast", 3),
            ("kerberoasted", 3),
            ("roastable account", 2),
        ],
        "data_sources": [
            "Windows Security 4769: service ticket requests, watch encryption type 0x17 (RC4)",
            "Windows Security 4768: normal TGT requests for baseline comparison",
        ],
        "sigma_categories": ["kerberos_ticket_request"],
        "detection": (
            "Alert on bursts of 4769 requests for many service accounts from one host, "
            "especially RC4-encrypted tickets for accounts that normally use AES."
        ),
        "validate": (
            "Request a lab service ticket in the lab and confirm 4769 records encryption "
            "type and account, then check RC4 requests against the lab baseline."
        ),
    },
    {
        "id": "T1550.002",
        "name": "Use Alternate Authentication Material: Pass the Hash",
        "tactic": "Lateral Movement",
        "keywords": [
            ("pass the hash", 3),
            ("ntlm hash reuse", 3),
            ("pth attack", 2),
        ],
        "data_sources": [
            "Windows Security 4624 Type 3: network logon",
            "Windows Security 4776: NTLM validation records",
            "Windows Security 4648: logon with explicit credentials",
            "Missing or mismatched password entry in the same logon sequence",
        ],
        "sigma_categories": ["logon_success", "explicit_logon"],
        "detection": (
            "Alert on Type 3 NTLM logons to admin shares from workstations that do not "
            "normally initiate them, and on explicit-credential logons by standard users."
        ),
        "validate": (
            "Make a lab Type 3 logon from a lab host and confirm the source workstation "
            "fields let you separate normal service traffic from interactive misuse."
        ),
    },
    {
        "id": "T1557.001",
        "name": "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
        "tactic": "Credential Access",
        "keywords": [
            ("llmnr poisoning", 3),
            ("nbt-ns poisoning", 3),
            ("smb relay", 3),
            ("llmnr", 2),
        ],
        "data_sources": [
            "Network capture or NDR records for LLMNR and NBT-NS responses on the segment",
            "Sysmon 3: outbound SMB connections from many hosts to one unusual host",
            "Windows Security 4624 Type 3: relayed logons landing on the target",
            "Sysmon 22 covers DNS only; do not expect LLMNR queries here",
        ],
        "sigma_categories": ["network_connection", "logon_success"],
        "detection": (
            "Alert on one host answering name-resolution broadcasts for many names, and "
            "on SMB authentication flowing to a host that is not the intended server. "
            "Disabling LLMNR and NBT-NS removes most of the surface."
        ),
        "validate": (
            "On a lab segment, confirm NDR or capture tooling records LLMNR responses "
            "with responder host and queried name before writing the relay rule."
        ),
    },
    {
        "id": "T1021.001",
        "name": "Remote Services: Remote Desktop Protocol",
        "tactic": "Lateral Movement",
        "keywords": [
            ("rdp lateral movement", 3),
            ("remote desktop protocol", 1),
            ("remote desktop", 1),
            ("rdp", 1),
        ],
        "data_sources": [
            "Windows Security 4624 Type 10: remote interactive logon",
            "TerminalServices LocalSessionManager Operational 21: session logon succeeded",
            "Sysmon 3: outbound connections to port 3389",
            "TerminalServices RemoteConnectionManager Operational 1149: "
            "user authentication succeeded",
        ],
        "sigma_categories": ["remote_logon", "network_connection"],
        "detection": (
            "Alert on Type 10 logons to servers from user workstations, and on RDP to "
            "hosts that do not normally receive it. Join the Type 10 logon to the "
            "LocalSessionManager session logon event on the target."
        ),
        "validate": (
            "Make a lab RDP connection and confirm 4624 Type 10, the LocalSessionManager "
            "session logon event, and the Sysmon 3 3389 connection all appear with the "
            "same source address."
        ),
    },
    {
        "id": "T1021.002",
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
        "keywords": [
            ("smb lateral movement", 3),
            ("admin shares", 3),
            ("admin share", 3),
            ("psexec", 2),
        ],
        "data_sources": [
            "Windows Security 5140: network share accessed",
            "Windows Security 5145: network share object accessed (requires auditing)",
            "System 7045: service installed on the target (common follow-on)",
            "Sysmon 3: outbound connections to port 445",
            "Sysmon 1: service control tooling on the target host",
        ],
        "sigma_categories": ["share_access", "service_creation", "network_connection"],
        "detection": (
            "Alert on ADMIN$ and C$ share access from workstations, and on share access "
            "followed within minutes by a new service on the target. Management servers "
            "that legitimately do this need named exclusions."
        ),
        "validate": (
            "Access a lab ADMIN$ share from a lab host and confirm 5140 and the follow-on "
            "service events can be joined on source address and time."
        ),
    },
    {
        "id": "T1021.006",
        "name": "Remote Services: Windows Remote Management",
        "tactic": "Lateral Movement",
        "keywords": [
            ("winrm", 3),
            ("windows remote management", 3),
            ("powershell remoting", 3),
            ("remote powershell", 2),
        ],
        "data_sources": [
            "Windows Security 4624 Type 3: network logon to the target",
            "Sysmon 3: outbound connections to ports 5985 and 5986",
            "PowerShell Operational 4104: script blocks on the target host",
            "WinRM Operational events for session creation (channel and IDs vary by version)",
        ],
        "sigma_categories": ["network_connection", "powershell_script_block", "logon_success"],
        "detection": (
            "Alert on WinRM connections from workstations to servers outside the admin "
            "jump-host pattern, and join to script blocks on the target host."
        ),
        "validate": (
            "Open a lab WinRM session and confirm the target records the logon, the "
            "network connection on 5985 or 5986, and any script block events."
        ),
    },
    {
        "id": "T1562.001",
        "name": "Impair Defenses: Disable or Modify Tools",
        "tactic": "Defense Evasion",
        "keywords": [
            ("disable antivirus", 3),
            ("disabled antivirus", 3),
            ("antivirus disabled", 3),
            ("antivirus was disabled", 3),
            ("defender disabled", 3),
            ("defender was disabled", 3),
            ("tampered with defender", 3),
            ("stopped the edr", 3),
            ("disable security tools", 3),
            ("set-mppreference", 3),
            ("add-mppreference exclusion", 2),
        ],
        "data_sources": [
            "System 7036 and related service state events for security services",
            "Microsoft-Windows-Windows Defender/Operational: protection state changes",
            "Sysmon 1: tamper-shaped commands against security products",
            "Windows Security 4688: process creation (if auditing is on)",
        ],
        "sigma_categories": ["service_state_change", "process_creation"],
        "detection": (
            "Alert on security service stops, Defender protection changes, and tamper "
            "commands by interactive users. Tamper protection should make most of these "
            "fail loudly, which is the point."
        ),
        "validate": (
            "In the lab, attempt a harmless settings query (not a tamper) and confirm the "
            "Defender operational channel records state reads separately from changes."
        ),
    },
    {
        "id": "T1562.002",
        "name": "Impair Defenses: Disable Windows Event Logging",
        "tactic": "Defense Evasion",
        "keywords": [
            ("disable windows event logging", 3),
            ("disabled event logging", 3),
            ("event logging disabled", 3),
            ("event logging was disabled", 3),
            ("event log service stopped", 3),
            ("audit policy changed to disable", 3),
            ("audit policy was changed", 2),
        ],
        "data_sources": [
            "Windows Security 4719: system audit policy changed",
            "System 7036: Windows Event Log service entered the stopped state",
        ],
        "sigma_categories": ["audit_policy_change", "service_state_change"],
        "detection": (
            "Alert on 4719 changes that reduce auditing and on Event Log service stops "
            "outside maintenance. Forwarding logs off-host is what makes later gaps "
            "and clears visible after the fact."
        ),
        "validate": (
            "Change a lab audit policy setting and confirm 4719 records the change, then "
            "restore the lab setting and confirm the restore event too."
        ),
    },
    {
        "id": "T1070.001",
        "name": "Indicator Removal: Clear Windows Event Logs",
        "tactic": "Defense Evasion",
        "keywords": [
            ("cleared event logs", 3),
            ("event log cleared", 3),
            ("event logs were cleared", 3),
            ("clearing event logs", 3),
            ("wevtutil cl", 3),
            ("log clearing", 2),
        ],
        "data_sources": [
            "Windows Security 1102: audit log cleared",
            "System 104: event log cleared (System channel)",
            "Sysmon 1: wevtutil or log-clearing commands on the command line",
        ],
        "sigma_categories": ["log_cleared", "process_creation"],
        "detection": (
            "Alert on 1102 and System 104 immediately; off-host forwarding decides "
            "whether the cleared content survives for the investigation."
        ),
        "validate": (
            "Clear a lab-only event channel in the lab and confirm 1102 or 104 appears "
            "and reaches the forwarder before the clear takes effect."
        ),
    },
    {
        "id": "T1046",
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "keywords": [
            ("network service discovery", 3),
            ("port scan", 2),
            ("port scanning", 3),
            ("service enumeration", 2),
            ("scanned the network", 2),
        ],
        "data_sources": [
            "Sysmon 3: outbound connections to many ports or hosts from one process",
            "Firewall deny logs for systematic port patterns",
            "Windows Security 5152: filtering platform dropped packet (if that auditing "
            "is on) is noisy; prefer flow records",
            "NetFlow or VPC flow records for fan-out patterns",
        ],
        "sigma_categories": ["network_connection", "port_scan_correlation"],
        "detection": (
            "Alert on one host touching many ports in minutes, with the originating "
            "process from Sysmon 1 or 3 to separate scanners from misconfigured services."
        ),
        "validate": (
            "Run a lab port check against a lab host subset and confirm the flow view "
            "shows fan-out, then tune out approved vulnerability scanners by source."
        ),
    },
    {
        "id": "T1033",
        "name": "System Owner/User Discovery",
        "tactic": "Discovery",
        "keywords": [
            ("system owner discovery", 3),
            ("whoami", 1),
            ("logged on user enumeration", 3),
            ("quser", 1),
            ("qwinsta", 1),
            ("enumerated logged on users", 3),
            ("enumeration of logged on users", 3),
        ],
        "data_sources": [
            "Sysmon 1: whoami, quser, and qwinsta command lines",
            "Windows Security 4688: process creation (if auditing is on)",
        ],
        "sigma_categories": ["process_creation"],
        "detection": (
            "Discovery commands alone are low signal. Alert when they cluster with "
            "follow-on actions such as remote logons or share access in the same session."
        ),
        "validate": (
            "Run lab discovery commands as a lab user and confirm parent process and "
            "command line are recorded for the clustering rule."
        ),
    },
    {
        "id": "T1537",
        "name": "Transfer Data to Cloud Account",
        "tactic": "Exfiltration",
        "keywords": [
            ("transfer data to cloud account", 3),
            ("exfiltration to external cloud account", 3),
            ("data transferred to external cloud", 3),
            ("rclone to external", 2),
            ("rclone to an external", 2),
            ("rclone exfiltration", 3),
        ],
        "data_sources": [
            "Sysmon 3: large outbound transfers to cloud storage endpoints",
            "Sysmon 1: rclone or cloud sync tooling command lines",
            "Proxy logs: PUT and POST volume to file-sharing and storage hosts",
            "CloudTrail on the receiving side is usually not visible; rely on egress data",
        ],
        "sigma_categories": ["network_connection", "process_creation", "egress_volume"],
        "detection": (
            "Alert on first-seen cloud storage destinations and on sync tools uploading "
            "from servers. Egress volume per host and destination is the practical signal."
        ),
        "validate": (
            "Upload a lab marker file to a lab storage account and confirm proxy and "
            "flow records show destination and bytes for the alert to use."
        ),
    },
    {
        "id": "T1486",
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "keywords": [
            ("data encrypted for impact", 3),
            ("ransomware", 3),
            ("encrypted files for ransom", 3),
            ("mass file encryption", 3),
        ],
        "data_sources": [
            "Sysmon 11: new files created at high volume in user directories "
            "(Sysmon 11 records creation, not renames)",
            "Sysmon 1: shadow copy deletion commands around the encryption window",
            "Windows Security 4663: high-volume file access (requires a SACL)",
            "Backup and snapshot logs for the deletion side of the event",
        ],
        "sigma_categories": ["file_creation", "process_creation"],
        "detection": (
            "Alert on file creation and modification volume far above baseline per "
            "host, joined to shadow-copy deletion. Volume per hour, not file "
            "names, is the reliable signal."
        ),
        "validate": (
            "Rename a folder of lab marker files and confirm the file-rate view reacts, "
            "then confirm backup software activity is excluded by process and host role."
        ),
    },
    {
        "id": "T1105",
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "keywords": [
            ("ingress tool transfer", 3),
            ("downloaded tooling", 2),
            ("downloaded payload", 2),
            ("remote tool download", 3),
            ("tool transferred in", 2),
        ],
        "data_sources": [
            "Sysmon 3: outbound connection from a non-browser process",
            "Sysmon 11: executable or script created after the download",
            "Proxy logs: host, path, and bytes for the transfer",
            "Sysmon 1: the spawned or run-from-memory follow-on process",
        ],
        "sigma_categories": ["network_connection", "file_creation"],
        "detection": (
            "Alert on non-browser processes fetching executables or scripts, and on "
            "executables created in Temp or user paths minutes after an outbound fetch."
        ),
        "validate": (
            "Download a benign lab marker file with a lab tool and confirm the network, "
            "file-create, and process records join on host and time."
        ),
    },
]
