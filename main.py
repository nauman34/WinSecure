"""WinSecure CLI and GUI entry point."""
import argparse
import re
import sys
from datetime import datetime
from pathlib import Path
from winsecure.scanner import scan_target
from winsecure.reporting import write_html, write_pdf, write_json

BASE=Path(__file__).resolve().parent
OUTPUT=BASE/"output"
OUTPUT.mkdir(exist_ok=True)

def _safe_name(value):
    return re.sub(r"[^A-Za-z0-9_.-]","_",value)[:70]

def run_scan(target, report_format="both"):
    print("[+] Scanning authorized target: "+target)
    report=scan_target(target)
    stamp=datetime.now().strftime("%Y%m%d_%H%M%S")
    stem=OUTPUT/("WinSecure_"+_safe_name(target)+"_"+stamp)
    write_json(report,str(stem)+".json")
    if report_format in ("both","html"):
        write_html(report,str(stem)+".html")
    if report_format in ("both","pdf"):
        write_pdf(report,str(stem)+".pdf")
    print("[+] Findings: "+str(report["summary"]["total"])+" | "+str(report["summary"]["severity"]))
    print("[+] Reports saved to: "+str(OUTPUT))
    return report

def main():
    parser=argparse.ArgumentParser(description="WinSecure Windows security posture scanner")
    parser.add_argument("--target",help="Windows hostname/IP or localhost")
    parser.add_argument("--targets-file",help="Text file with one authorized target per line")
    parser.add_argument("--format",choices=("html","pdf","both"),default="both")
    args=parser.parse_args()
    if not args.target and not args.targets_file:
        from winsecure.gui import WinSecureApp
        WinSecureApp().mainloop()
        return
    targets=[args.target] if args.target else []
    if args.targets_file:
        targets += [line.strip() for line in Path(args.targets_file).read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.lstrip().startswith("#")]
    failures=0
    for target in targets:
        try:
            run_scan(target,args.format)
        except Exception as exc:
            failures+=1
            print("[!] "+target+": "+str(exc),file=sys.stderr)
    raise SystemExit(1 if failures else 0)

if __name__=="__main__":
    main()
