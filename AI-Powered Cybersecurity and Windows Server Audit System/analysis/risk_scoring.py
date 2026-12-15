"""Risk scoring: severity -> weight, overall 0-100 + category."""
from config import SEVERITY_ORDER

WEIGHTS = {"Critical": 25, "High": 15, "Medium": 8, "Low": 3, "Info": 0}

def overall_score(findings):
    if not findings:
        return 5, "Low"
    total = sum(WEIGHTS.get(f.get("severity", "Low"), 3) for f in findings)
    score = min(100, total)
    if any(f.get("severity") == "Critical" for f in findings) or score >= 70:
        level = "Critical" if score >= 70 else "High"
    elif score >= 40:
        level = "High"
    elif score >= 20:
        level = "Medium"
    else:
        level = "Low"
    return score, level

def categorize(findings):
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for f in findings:
        s = f.get("severity", "Low")
        if s in counts:
            counts[s] += 1
    return counts
