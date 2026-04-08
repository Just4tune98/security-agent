import sys
import os

# Add project root to path
sys.path.append(os.getcwd())

from core.engine import StreamingScanner

def test_sca():
    scanner = StreamingScanner()
    target = os.path.abspath("test_taint")
    print(f"Testing SCA on: {target}")
    
    # We only care about checking if it finds the file, so we check stdout/logs
    # But _run_pip_audit prints to stdout.
    findings = scanner._run_pip_audit(target)
    print(f"Findings count: {len(findings)}")

if __name__ == "__main__":
    test_sca()
