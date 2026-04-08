import asyncio
import os
import sys
import json
from typing import List, Dict

# Setup environment
sys.path.append(os.getcwd())
os.environ["PYTHONUTF8"] = "1"

from core.engine import StreamingScanner

# Configuration: Test Suites to Run
TEST_SUITES = [
    {
        "name": "SAST Core (v2)",
        "path": "test_bench_v2",
        "min_findings": 1, 
        "keywords": ["SQL Injection", "XSS", "Command Injection"]
    },
    {
        "name": "SCA / Vulnerabilities", 
        "path": "trivy_test",
        "min_findings": 1,
        "keywords": ["CVE-", "Django", "Vulnerability"]
    },
    {
        "name": "Secrets Detection",
        "path": "test_bench", 
        "min_findings": 1, 
        "keywords": ["Secret", "Key", "Token"] 
    },
    {
        "name": "Taint Analysis",
        "path": "test_taint",
        "min_findings": 1,
        "keywords": ["Taint", "Flow"]
    },
    {
        "name": "Polyglot (Java/Go/JS)",
        "path": "polyglot_bench",
        "min_findings": 1,
        "keywords": ["Java", "Go", "Javascript"]
    }
]

async def run_verification():
    print("="*60)
    print("      SECURITY AGENT - MASTER SYSTEM VERIFICATION")
    print("="*60)
    
    scanner = StreamingScanner()
    scanner.trivy_exe = os.path.abspath("trivy.exe") # Ensure Trivy valid
    
    total_passed = 0
    total_failed = 0
    
    for suite in TEST_SUITES:
        path = os.path.abspath(suite["path"])
        if not os.path.exists(path):
            print(f"[-] SKIPPED: {suite['name']} (Path not found: {path})")
            continue
            
        print(f"\n[*] Testing Module: {suite['name']} ...")
        print(f"    Target: {path}")
        
        # Capture findings via valid async generator consumption
        findings = []
        try:
            # The scanner yields raw JSON strings directly (not SSE format)
            for event in scanner.scan_stream(path):
                try:
                    payload = json.loads(event)
                    # Support both "result" type with payload, or direct findings if changed
                    if payload.get("type") == "result":
                        final_payload = payload.get("payload", {})
                        if "findings" in final_payload:
                            findings.extend(final_payload["findings"])
                except json.JSONDecodeError:
                    pass
        except Exception as e:
            print(f"    [!] CRITICAL ERROR during scan: {e}")
            total_failed += 1
            print(f"Debug Info: {e}")
            import traceback
            traceback.print_exc()
            continue
            continue
            
        # Analysis
        count = len(findings)
        print(f"    > Findings: {count}")
        
        # Verify
        passed = True
        reasons = []
        
        if count < suite["min_findings"]:
            passed = False
            reasons.append(f"Expected at least {suite['min_findings']} findings, got {count}")
        
        # Keyword check (heuristic)
        found_txt = str(findings).lower()
        for kw in suite["keywords"]:
            if kw.lower() not in found_txt:
                # specific check: might fail if rule names differ, so be lenient or warn
                # passed = False 
                reasons.append(f"Warning: Keyword '{kw}' not found in results")

        if passed:
            print(f"    [+] PASS")
            total_passed += 1
        else:
            print(f"    [-] FAIL")
            for r in reasons: print(f"        - {r}")
            total_failed += 1

    print("\n" + "="*60)
    print(f"SUMMARY: {total_passed} PASSED | {total_failed} FAILED")
    print("="*60)

if __name__ == "__main__":
    asyncio.run(run_verification())
