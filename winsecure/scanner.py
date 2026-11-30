"""Read-only Windows inventory and transparent security configuration checks."""
import base64
import json
import platform
import subprocess
from datetime import datetime, timezone

POWERSHELL = r"""
$ErrorActionPreference = "SilentlyContinue"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
$hotfixes = @(Get-HotFix | Select-Object -First 150 HotFixID,InstalledOn,Description)
$admins = @()
try { $admins = @(Get-LocalGroupMember Administrators | ForEach-Object { [PSCustomObject]@{Name=$_.Name;ObjectClass=$_.ObjectClass;PrincipalSource=$_.PrincipalSource} }) } catch {}
$fw = @(Get-NetFirewallProfile | ForEach-Object { [PSCustomObject]@{Name=$_.Name;Enabled=$_.Enabled;Inbound=[string]$_.DefaultInboundAction} })
$def = Get-MpComputerStatus
$pref = Get-MpPreference
$smb = Get-SmbServerConfiguration
$rdp = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections
$nla = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication
$pslog = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging
$trans = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' -Name EnableTranscripting
$services = @(Get-CimInstance Win32_Service | Where-Object {$_.State -eq 'Running' -and $_.StartMode -eq 'Auto'} | Select-Object -First 100 Name,DisplayName,StartName,PathName)
$ports = @(Get-NetTCPConnection -State Listen | Select-Object -First 200 LocalAddress,LocalPort,OwningProcess)
$startup = @(Get-CimInstance Win32_StartupCommand | Select-Object -First 100 Name,Command,Location,User)
$tasks = @(Get-ScheduledTask | Where-Object {$_.State -ne 'Disabled'} | Select-Object -First 100 TaskName,TaskPath,State)
$shares = @(Get-SmbShare | Where-Object {$_.Name -notmatch '^(ADMIN|C|IPC)\$'} | Select-Object Name,Path)
[PSCustomObject]@{
 ComputerName=$env:COMPUTERNAME
 OS=[PSCustomObject]@{Caption=$os.Caption;Version=$os.Version;Build=$os.BuildNumber;Architecture=$os.OSArchitecture}
 Manufacturer=$cs.Manufacturer;Model=$cs.Model;Domain=$cs.Domain;DomainJoined=$cs.PartOfDomain
 Hotfixes=$hotfixes;Administrators=$admins;Firewall=$fw
 Defender=[PSCustomObject]@{Available=($null -ne $def);AV=$def.AntivirusEnabled;RealTime=$def.RealTimeProtectionEnabled;Exclusions=@($pref.ExclusionPath)+@($pref.ExclusionProcess)+@($pref.ExclusionExtension)}
 SMB=[PSCustomObject]@{SMB1=$smb.EnableSMB1Protocol;RequireSigning=$smb.RequireSecuritySignature;EnableSigning=$smb.EnableSecuritySignature}
 RDP=[PSCustomObject]@{Enabled=($rdp.fDenyTSConnections -eq 0);NLA=($nla.UserAuthentication -eq 1)}
 PSLogging=[PSCustomObject]@{ScriptBlock=($pslog.EnableScriptBlockLogging -eq 1);Transcription=($trans.EnableTranscripting -eq 1)}
 Services=$services;Ports=$ports;Startup=$startup;Tasks=$tasks;Shares=$shares
} | ConvertTo-Json -Depth 7 -Compress
"""

def _run_powershell(target):
    encoded = base64.b64encode(POWERSHELL.encode("utf-16le")).decode("ascii")
    local = target.lower() in ("localhost", ".", "127.0.0.1")
    if local:
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded]
    else:
        safe_target = target.replace("'", "''")
        remote = ("$s=[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('" + encoded +
                  "')); Invoke-Command -ComputerName '" + safe_target +
                  "' -ScriptBlock ([ScriptBlock]::Create($s)) -ErrorAction Stop | ConvertTo-Json -Depth 7 -Compress")
        command = ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", remote]
    proc = subprocess.run(command, capture_output=True, text=True, timeout=240)
    if proc.returncode:
        raise RuntimeError((proc.stderr or proc.stdout or "PowerShell command failed").strip())
    raw = proc.stdout.strip()
    start = raw.find("{")
    if start < 0:
        raise RuntimeError("PowerShell returned no JSON. Verify permissions and remoting.")
    return json.loads(raw[start:])

def _assess(asset):
    findings = []
    def add(fid, title, severity, evidence, remediation, mitre=None, category="Configuration"):
        findings.append({"id":fid,"title":title,"severity":severity,"evidence":str(evidence)[:1000],
                         "remediation":remediation,"mitre":mitre or [],"category":category})
    disabled = [x.get("Name") for x in asset.get("Firewall", []) if x.get("Enabled") is False]
    if disabled:
        add("WS-FW-001","Windows Firewall profile disabled","High",", ".join(disabled),
            "Enable all applicable firewall profiles and review inbound rules.",["T1562.001"],"Firewall")
    smb = asset.get("SMB") or {}
    if smb.get("SMB1") is True:
        add("WS-SMB-001","SMBv1 enabled","Critical","SMB1=True",
            "Disable SMBv1 after checking application dependencies; use SMB 3.x.",["T1021.002"],"Network")
    if smb.get("RequireSigning") is False:
        add("WS-SMB-002","SMB signing not required","Medium","RequireSecuritySignature=False",
            "Assess compatibility and enforce SMB signing through policy where appropriate.",["T1021.002"],"Network")
    defender = asset.get("Defender") or {}
    if defender.get("Available") and defender.get("AV") is False:
        add("WS-DEF-001","Microsoft Defender Antivirus disabled","High","AntivirusEnabled=False",
            "Verify another approved endpoint protection product is active; otherwise enable Defender.",["T1562.001"],"Endpoint Protection")
    if defender.get("Available") and defender.get("RealTime") is False:
        add("WS-DEF-002","Defender real-time protection disabled","High","RealTimeProtectionEnabled=False",
            "Restore real-time protection and investigate policy changes.",["T1562.001"],"Endpoint Protection")
    if defender.get("Exclusions"):
        add("WS-DEF-003","Defender exclusions configured","Medium",
            str(len(defender["Exclusions"]))+" exclusion entries returned",
            "Review each exclusion, remove unnecessary entries and document business justification.",["T1562.001"],"Endpoint Protection")
    rdp = asset.get("RDP") or {}
    if rdp.get("Enabled") and not rdp.get("NLA"):
        add("WS-RDP-001","RDP enabled without NLA","High","RDP enabled; NLA disabled",
            "Enable NLA and restrict RDP through VPN/management networks and least privilege.",["T1021.001"],"Remote Access")
    if rdp.get("Enabled"):
        add("WS-RDP-002","RDP is enabled","Info","RDP enabled",
            "Confirm business need; restrict source networks, use MFA-capable access gateways and monitor logons.",["T1021.001"],"Remote Access")
    logging = asset.get("PSLogging") or {}
    if not logging.get("ScriptBlock"):
        add("WS-PS-001","PowerShell Script Block Logging disabled","Medium","Policy not enabled",
            "Enable Script Block Logging through managed Group Policy and centralize event logs.",["T1059.001"],"Logging")
    if not logging.get("Transcription"):
        add("WS-PS-002","PowerShell transcription disabled","Low","Policy not enabled",
            "Consider enabling transcription to protected central storage, subject to privacy policy.",["T1059.001"],"Logging")
    admins = asset.get("Administrators") or []
    if len(admins) > 5:
        add("WS-ADM-001","Large local Administrators group","Medium",str(len(admins))+" entries enumerated",
            "Review membership and remove unnecessary privileged accounts/groups.",["T1078","T1087.001"],"Identity")
    sensitive = [p for p in asset.get("Ports",[]) if p.get("LocalPort") in (21,23,135,139,445,3389,5985,5986)]
    if sensitive:
        evidence = ", ".join(str(x.get("LocalAddress"))+":"+str(x.get("LocalPort")) for x in sensitive[:25])
        add("WS-NET-001","Sensitive ports listening (review)","Info",evidence,
            "Confirm business need and restrict exposure. A listening port alone is not proof of vulnerability.",
            ["T1016","T1021.001","T1021.002"],"Network")
    if asset.get("Tasks"):
        add("WS-TASK-001","Scheduled tasks inventoried","Info",str(len(asset["Tasks"]))+" tasks sampled",
            "Review task actions, run-as identities and writable script paths; inventory alone is not proof of persistence.",
            ["T1053.005"],"Persistence")
    if asset.get("Startup"):
        add("WS-START-001","Startup entries inventoried","Info",str(len(asset["Startup"]))+" entries sampled",
            "Review unfamiliar entries and validate executable signatures and paths.",["T1078"],"Persistence")
    if not findings:
        add("WS-BASE-000","No built-in rule triggered","Info","No findings matched the current rules.",
            "Review collected inventory and compare against your organization's approved security baseline.")
    return findings

def scan_target(target):
    if platform.system() != "Windows":
        raise RuntimeError("Run WinSecure from a Windows computer.")
    asset = _run_powershell(target)
    findings = _assess(asset)
    levels = ("Critical","High","Medium","Low","Info")
    counts = {level:sum(1 for item in findings if item["severity"] == level) for level in levels}
    return {"schema_version":"1.0","tool":"WinSecure","target":target,
            "scan_time_utc":datetime.now(timezone.utc).isoformat(),"asset":asset,
            "findings":findings,"summary":{"total":len(findings),"severity":counts}}
