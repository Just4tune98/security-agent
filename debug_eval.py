import sys
import os
import json

# Setup path to import core
sys.path.append(os.getcwd())

from core.engine import StreamingScanner

def debug_semgrep_eval():
    scanner = StreamingScanner()
    target = os.path.abspath("test_bench_polyglot/46_node_eval.js")
    
    print(f"Scanning {target}...")
    results = scanner._run_semgrep(target)
    
    print("--- FINDINGS SUMMARY ---")
    for r in results.get("results", []):
        rid = r.get("check_id")
        extra = r.get("extra", {})
        sev = extra.get("severity")
        meta = extra.get("metadata", {})
        impact = meta.get("impact", "N/A")
        print(f"Rule: {rid}")
        print(f"Severity: {sev}")
        print(f"Impact Metadata: {impact}")
        print("-" * 30)

if __name__ == "__main__":
    debug_semgrep_eval()
