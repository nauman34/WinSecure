# WinSecure

A defensive Windows security posture scanner for local and authorized remote Windows hosts. It collects configuration inventory, applies transparent rule-based checks, maps findings to MITRE ATT&CK Enterprise techniques, and generates HTML, PDF and JSON reports.

## Checks
OS/build and hotfix inventory; local Administrators; Windows Firewall profiles; Microsoft Defender status and exclusions; SMBv1 and SMB signing; RDP/NLA; PowerShell Script Block Logging and transcription; auto-start services; listening TCP ports; startup entries; scheduled tasks; and non-default SMB shares.

## Requirements
- Run the scanner from Windows 10/11 or Windows Server 2016+.
- Python 3.10+ and Windows PowerShell.
- Administrator rights recommended for complete inventory.
- Remote scans require PowerShell Remoting (WinRM), network access, and an account authorized on the target. The tool uses the current Windows identity and stores no passwords.

## Install
```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
python main.py
```

## Usage
GUI: `python main.py`

Local CLI: `python main.py --target localhost --format both`

Remote: `python main.py --target PC-001 --format both`

Multiple targets: `python main.py --targets-file targets.txt --format both`

The targets file contains one authorized hostname/IP per line; blank lines and lines beginning with # are ignored.

## Remote prerequisites
On each authorized target, run elevated PowerShell: `Enable-PSRemoting -Force`. Prefer Kerberos/domain authentication. Do not expose WinRM to the public internet or weaken authentication to make a scan work. Restrict management access to approved scanner hosts.

## Reports
Reports are created in output/ as timestamped HTML, PDF and JSON files.

## Important limitations
This is a read-only configuration and known-exposure assessment, not a penetration test. It does not exploit systems, dump credentials, change settings, or guarantee zero-day detection. It inventories hotfixes but does not assert CVEs based only on a missing KB. Use Microsoft's Security Update Guide or a validated vulnerability management feed for authoritative CVE-to-patch correlation. MITRE mapping indicates relevant adversary techniques, not evidence that an attack occurred. Validate findings before remediation. Use only on systems you own or are explicitly authorized to assess.

## Publish / update
```bash
git clone https://github.com/nauman34/WinSecure.git
cd WinSecure
git add .
git commit -m "Update WinSecure"
git push origin main
```
