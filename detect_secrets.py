import re
import sys

def detect_secrets(file_path):
    issues = []
    
    with open(file_path, 'r', encoding='utf-8') as f:
        lines = f.readlines()
        
    for i, line in enumerate(lines):
        line_num = i + 1
        
        # 1. Detect Hardcoded AWS Keys
        if re.search(r'(AKIA|ASIA)[0-9A-Z]{16}', line):
            issues.append(f"[Line {line_num}] [CRITICAL] AWS Access Key detected")
            
        # 2. Detect Generic 'PASSWORD' assignments
        if re.search(r'(?i)(password|secret|key)\s*=\s*["\'].+["\']', line):
            issues.append(f"[Line {line_num}] [HIGH] Potential Hardcoded Credential")

        # 3. Detect Information Exposure via os.environ
        if 'os.environ' in line and 'return' in line:
             issues.append(f"[Line {line_num}] [MEDIUM] Potential Environment Variable Leakage")

    if issues:
        print(f"[-] Vulnerabilities found in {file_path}:")
        for issue in issues:
            print(f"    {issue}")
        sys.exit(1)
    else:
        print(f"[+] No secrets detected in {file_path}")
        sys.exit(0)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python detect_secrets.py <file>")
        sys.exit(1)
    detect_secrets(sys.argv[1])
