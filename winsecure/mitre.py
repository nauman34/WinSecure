"""Bundled MITRE ATT&CK Enterprise technique mappings and optional STIX refresh."""
BUNDLED = {
    "T1078": ("Valid Accounts", "https://attack.mitre.org/techniques/T1078/"),
    "T1021.001": ("Remote Services: RDP", "https://attack.mitre.org/techniques/T1021/001/"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", "https://attack.mitre.org/techniques/T1021/002/"),
    "T1059.001": ("PowerShell", "https://attack.mitre.org/techniques/T1059/001/"),
    "T1053.005": ("Scheduled Task", "https://attack.mitre.org/techniques/T1053/005/"),
    "T1562.001": ("Disable or Modify Tools", "https://attack.mitre.org/techniques/T1562/001/"),
    "T1087.001": ("Local Account Discovery", "https://attack.mitre.org/techniques/T1087/001/"),
    "T1016": ("System Network Configuration Discovery", "https://attack.mitre.org/techniques/T1016/"),
}

def get_techniques(refresh=False):
    result = dict(BUNDLED)
    if not refresh:
        return result
    try:
        import requests
        url = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
        response = requests.get(url, timeout=20)
        response.raise_for_status()
        for obj in response.json().get("objects", []):
            if obj.get("type") != "attack-pattern" or obj.get("revoked") or obj.get("deprecated"):
                continue
            ext = next((x for x in obj.get("external_references", []) if x.get("source_name") == "mitre-attack"), None)
            if ext and ext.get("external_id", "").startswith("T"):
                tid = ext["external_id"]
                result[tid] = (obj.get("name", tid), ext.get("url", "https://attack.mitre.org/"))
    except Exception:
        pass
    return result
