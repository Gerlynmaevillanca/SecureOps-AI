"""Generate demo collector JSON exercising all 8 detections. Lab-safe fake data."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).parent / "audit_sample.json"

def iso(dt):
    return dt.astimezone(timezone.utc).isoformat()

def main():
    now = datetime.now(timezone.utc)
    events = []
    # 1) brute force: 8x 4625 for victim in 20 min
    for i in range(8):
        events.append({"event_id": 4625, "time": iso(now - timedelta(minutes=20 - i * 2)),
                       "account": "victim", "source_ip": "203.0.113.44", "logon_type": "3"})
    # 2) unusual hours: 4624 at 02:30 Sunday-ish
    odd = (now - timedelta(days=1)).replace(hour=2, minute=30)
    events.append({"event_id": 4624, "time": iso(odd), "account": "admin", "source_ip": "10.0.0.12", "logon_type": "10"})
    events.append({"event_id": 4624, "time": iso(now - timedelta(hours=2)), "account": "jdoe", "source_ip": "10.0.0.15", "logon_type": "2"})

    audit = {
        "hostname": "WIN-SRV2019-LAB",
        "collected_at": iso(now),
        "os": {"Caption": "Microsoft Windows Server 2019 Standard", "Version": "10.0.17763",
               "BuildNumber": "17763", "LastBootUpTime": iso(now - timedelta(days=120))},
        "hotfixes": [{"HotFixID": "KB5000001", "InstalledOn": iso(now - timedelta(days=200))}],
        "missing_updates": "KB5036896, KB5035855 pending (critical RCE)",
        "pending_updates": 2,
        "firewall": [{"Name": "Domain", "Enabled": "True"}, {"Name": "Public", "Enabled": "False"},
                     {"Name": "Private", "Enabled": "False"}],
        "password_policy": {"min_length": 6, "max_age": 60, "lockout_threshold": 0,
                            "raw": "Minimum password length 6, Maximum password age 60 days, Lockout threshold Never"},
        "users": [
            {"Name": "Administrator", "Enabled": True, "LastLogon": iso(now - timedelta(hours=1))},
            {"Name": "old_intern", "Enabled": True, "LastLogon": iso(now - timedelta(days=95))},
            {"Name": "svc_backup", "Enabled": True, "LastLogon": None},
        ],
        "groups": [{"group": "Administrators",
                    "members": ["WIN-SRV2019-LAB\\Administrator", "WIN-SRV2019-LAB\\jdoe",
                                "WIN-SRV2019-LAB\\old_intern", "WIN-SRV2019-LAB\\temp_helpdesk",
                                "WIN-SRV2019-LAB\\svc_backup"]}],
        "events": events,
    }
    # force outdated flag for clarity
    audit["os"]["outdated"] = "uptime 120d, newest hotfix 200d old"
    OUT.write_text(json.dumps(audit, indent=2))
    print(f"wrote {OUT} ({len(events)} events)")

if __name__ == "__main__":
    main()
