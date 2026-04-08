import os
import sys
import json
import shutil
from core.engine import StreamingScanner

def setup_test_env(target_dir):
    if os.path.exists(target_dir):
        shutil.rmtree(target_dir)
    os.makedirs(target_dir)

    # 1. SAST Vulnerability (Python)
    with open(os.path.join(target_dir, "vuln.py"), "w") as f:
        f.write("import os\n")
        f.write("def run_cmd(cmd):\n")
        f.write("    os.system(cmd) # Rule: python.lang.security.os-system.os-system\n")
        f.write("    eval('print(1)') # Rule: python.lang.security.audit.eval-adoption.eval-adoption\n")

    # 2. SCA Vulnerability (requirements.txt)
    with open(os.path.join(target_dir, "requirements.txt"), "w") as f:
        f.write("Django==2.0\n") # Known high severity vulns

    # 3. Secrets (Trivy/Gitleaks - Gitleaks needs git, Trivy fs might find it)
    with open(os.path.join(target_dir, "secrets.txt"), "w") as f:
        f.write("aws_key = 'AKIAIMNOVALIDKEYFOREXAMPLE'\n")

    # 4. Forensics (Logic Bomb)
    with open(os.path.join(target_dir, "bomb.py"), "w") as f:
        f.write("import datetime\n")
        f.write("if datetime.date.today() > datetime.date(2025, 1, 1):\n")
        f.write("    import shutil\n")
        f.write("    shutil.rmtree('/')\n")

def run_verification():
    scanner = StreamingScanner()
    test_dir = os.path.join(os.getcwd(), "temp_verification_bench")
    
    print(f"[*] Setting up test environment in {test_dir}...")
    setup_test_env(test_dir)

    print("[*] Running Scanner...")
    findings = []
    try:
        for chunk in scanner.scan_stream(test_dir):
            data = json.loads(chunk)
            if data['type'] == 'log':
                print(f"LOG: {data['message'].strip()}")
            elif data['type'] == 'result':
                findings = data['payload']['findings']
    except Exception as e:
        print(f"[!] Exception during scan: {e}")

    print("\n[*] Analysis Results:")
    found_sast = False
    found_sca = False
    found_secrets = False
    found_forensics = False

    for f in findings:
        msg = f['extra']['message']
        severity = f['extra']['severity']
        print(f" - [{severity}] {msg}")

        if "os.system" in msg or "eval" in msg: found_sast = True
        if "Django" in msg: found_sca = True
        if "AWS" in msg or "Secret" in msg or "AKIA" in msg: found_secrets = True
        if "TIMEBOMB" in msg: found_forensics = True
    
    print("-" * 30)
    if found_sast: print("[OK] SAST Module (Semgrep)")
    else: print("[FAIL] SAST Module (Check Semgrep installation/rules)")

    if found_sca: print("[OK] SCA Module (Pip-Audit)")
    else: print("[FAIL] SCA Module (Check pip-audit)")

    if found_secrets: print("[OK] Secrets Module (Trivy/Custom)")
    else: print("[FAIL] Secrets Module")

    if found_forensics: print("[OK] Forensics Module")
    else: print("[FAIL] Forensics Module")

    # Clean up
    # shutil.rmtree(test_dir)

if __name__ == "__main__":
    run_verification()
