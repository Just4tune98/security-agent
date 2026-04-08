import os
import sys
import sqlite3
from core.reporter import generate_pdf

DB_PATH = "security_agent.db"

def verify():
    if not os.path.exists(DB_PATH):
        print("[-] DB File security_agent.db not found.")
        sys.exit(1)
        
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Check if table exists
    try:
        cursor.execute("SELECT count(*) FROM scans")
        count = cursor.fetchone()[0]
        print(f"[+] DB: Found {count} scans in history.")
        
        # Get latest scan
        cursor.execute("SELECT id, target, findings, stats, timestamp FROM scans ORDER BY id DESC LIMIT 1")
        row = cursor.fetchone()
        
        if row:
            scan_id, target, findings_str, stats, ts = row
            print(f"[+] DB: Latest scan ID={scan_id} on {target} at {ts}")
            
            import json
            findings = json.loads(findings_str)
            print(f"[+] DB: Findings loaded: {len(findings)}")
            
            # Generate Report
            data = {
                "scan_info": {"target": target, "timestamp": ts},
                "findings": findings
            }
            out_pdf = "test_enterprise_report.pdf"
            generate_pdf(data, out_pdf)
            if os.path.exists(out_pdf):
                print(f"[+] Reporting: Generated {out_pdf} ({os.path.getsize(out_pdf)} bytes)")
            else:
                print("[-] Reporting: Failed to generate PDF")
        else:
            print("[-] DB: No scans found to report on.")
            
    except Exception as e:
        print(f"[-] DB Error: {e}")
    finally:
        conn.close()

if __name__ == "__main__":
    verify()
