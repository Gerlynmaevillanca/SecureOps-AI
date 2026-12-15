"""Remediation guide — suggestive only. Every action requires admin approval.
Never auto-disables accounts or changes firewall (safety requirement)."""

GUIDE = {
    "failed_logins": ["Block/throttle offending source IP at perimeter after confirmation.",
                      "Force password reset for targeted account(s) if compromise suspected.",
                      "Enable account lockout policy; review Event 4740 lockouts.",
                      "Require administrator approval before disabling any account."],
    "firewall": ["Re-enable: Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True.",
                 "Audit inbound allow rules; remove any 'Allow Any' rules.",
                 "Confirm change in maintenance window with approval."],
    "password_policy": ["Set minimum length >= 8, complexity enabled, max age <= 42d.",
                        "Configure lockout threshold (e.g. 5) via GPO.",
                        "Communicate change to users before enforcing."],
    "inactive_users": ["Confirm owner/departure, then Disable-ADAccount / Disable-LocalUser (manual).",
                      "Move to leavers OU; remove privileged memberships.",
                      "Requires written approval - do not auto-disable on AI suspicion alone."],
    "unusual_hours": ["Contact user/manager to confirm legitimacy.",
                      "If unauthorized, isolate host and collect evidence before reset.",
                      "Consider logon-hours restrictions via AD after approval."],
    "outdated": ["Run Windows Update / WSUS scan; patch in test then prod.",
                "Reboot in approved window; verify build number post-patch."],
    "privileges": ["Review each privileged member; enforce least privilege.",
                  "Remove unjustified admins only after documented approval.",
                  "Enable auditing of privilege use (Event 4672/4732)."],
    "missing_updates": ["Install pending security updates; prioritize RCE KBs.",
                       "Verify with Get-HotFix after reboot."],
}

def for_finding(finding):
    steps = GUIDE.get(finding.get("check_id", ""), ["Investigate and document before acting."])
    numbered = " ".join(f"{i+1}) {s}" for i, s in enumerate(steps))
    return "ADMIN APPROVAL REQUIRED. " + numbered
