"""Central thresholds — tune without touching rules."""
CONFIG = {
    "brute_force_threshold": 5,        # failed logons (4625) in window -> alert
    "brute_force_window_min": 30,
    "inactive_days": 30,               # no logon for N days but account enabled
    "business_hours_start": 6,         # 06:00
    "business_hours_end": 20,          # 20:00 (exclusive)
    "min_password_length": 8,
    "max_password_age_days": 42,
    "max_hotfix_age_days": 90,         # newest hotfix older than this -> outdated
    "privileged_groups": ["Administrators", "Domain Admins", "Enterprise Admins"],
    "expected_admin_max": 3,           # more members than this -> excessive privilege
}

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}
