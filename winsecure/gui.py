"""Tkinter graphical interface for WinSecure."""
import os
import threading
import tkinter as tk
from tkinter import ttk, messagebox
from main import run_scan, OUTPUT

class WinSecureApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("WinSecure — Windows Security Assessment")
        self.geometry("850x610")
        self.minsize(700,480)
        self.configure(bg="#f2f5f9")
        header=tk.Frame(self,bg="#14233b",padx=22,pady=18)
        header.pack(fill="x")
        tk.Label(header,text="WinSecure",font=("Segoe UI",22,"bold"),fg="white",bg="#14233b").pack(anchor="w")
        tk.Label(header,text="Windows vulnerability & security posture assessment",fg="#c5d2e3",bg="#14233b").pack(anchor="w")
        body=ttk.Frame(self,padding=20)
        body.pack(fill="both",expand=True)
        ttk.Label(body,text="Assessment targets",font=("Segoe UI",13,"bold")).pack(anchor="w")
        ttk.Label(body,text="Enter localhost or authorized Windows hostnames/IPs, one per line.").pack(anchor="w",pady=5)
        self.targets=tk.Text(body,height=5,font=("Consolas",10))
        self.targets.pack(fill="x")
        self.targets.insert("1.0","localhost")
        bar=ttk.Frame(body); bar.pack(fill="x",pady=12)
        ttk.Label(bar,text="Report format:").pack(side="left")
        self.format=tk.StringVar(value="both")
        ttk.Combobox(bar,textvariable=self.format,values=("both","html","pdf"),state="readonly",width=10).pack(side="left",padx=8)
        self.scan_button=ttk.Button(bar,text="Start assessment",command=self.start_scan)
        self.scan_button.pack(side="left",padx=8)
        ttk.Button(bar,text="Open output folder",command=self.open_output).pack(side="left")
        ttk.Label(body,text="Scan activity",font=("Segoe UI",13,"bold")).pack(anchor="w",pady=(8,5))
        self.log=tk.Text(body,height=15,state="disabled",bg="#101827",fg="#d8e2ef",font=("Consolas",9))
        self.log.pack(fill="both",expand=True)
        ttk.Label(body,text="Read-only assessment. Scan only systems you are authorized to assess.",
                  foreground="#9a3c20").pack(anchor="w",pady=8)

    def _log(self,message):
        self.log.configure(state="normal")
        self.log.insert("end",message+"\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    def start_scan(self):
        targets=[x.strip() for x in self.targets.get("1.0","end").splitlines()
                 if x.strip() and not x.lstrip().startswith("#")]
        if not targets:
            messagebox.showwarning("Targets required","Enter at least one target.")
            return
        self.scan_button.configure(state="disabled")
        threading.Thread(target=self._worker,args=(targets,self.format.get()),daemon=True).start()

    def _worker(self,targets,report_format):
        for target in targets:
            self.after(0,self._log,"[+] Scanning "+target)
            try:
                result=run_scan(target,report_format)
                self.after(0,self._log,"[OK] "+target+": "+str(result["summary"]["total"])+" findings")
            except Exception as exc:
                self.after(0,self._log,"[ERROR] "+target+": "+str(exc))
        self.after(0,self.scan_button.configure,state="normal")
        self.after(0,self._log,"Completed. Reports: "+str(OUTPUT))

    def open_output(self):
        OUTPUT.mkdir(exist_ok=True)
        os.startfile(str(OUTPUT))
