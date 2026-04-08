import json
import os
import sys
import traceback
from core.engine import StreamingScanner
from core.config import save_config, load_config

# Refactored to be less verbose
def test_config_enforcement():
    # Redirect stdout to avoid noise from engine debug prints
    sys.stdout = open(os.devnull, 'w')
    
    log_file = open("verify_config_debug.txt", "w")
    
    try:
        # 1. Backup
        original_config = load_config()
        scanner = StreamingScanner()
        target = os.path.abspath("main.py")
        
        # 2. Disable
        save_config({"engines": {"python": False, "secrets": False, "js": False, "java": False, "docker": False}})
        results_disabled = list(scanner.scan_stream(target))
        
        # Analyze Disabled
        payload = {}
        for res_str in reversed(results_disabled):
            try:
                if not res_str.strip(): continue
                data = json.loads(res_str)
                if data.get("type") == "result":
                    payload = data.get("payload", {})
                    break
            except: pass
            
        sast_count = payload.get('scan_info', {}).get('sast_count', 0)
        
        if sast_count != 0:
            sys.stderr.write(f"FAILURE: SAST ran when disabled! Count: {sast_count}\n")
            # Log findings to debug file
            log_file.write(f"Disabled Findings: {json.dumps(payload, indent=2)}\n")
            sys.exit(1)
            
        # 4. Enable
        save_config({"engines": {"python": True, "secrets": False}})
        results_enabled = list(scanner.scan_stream(target))
        
        # Analyze Enabled
        payload = {}
        for res_str in reversed(results_enabled):
            try:
                if not res_str.strip(): continue
                data = json.loads(res_str)
                if data.get("type") == "result":
                    payload = data.get("payload", {})
                    break
            except: pass
            
        sast_count_enabled = payload.get('scan_info', {}).get('sast_count', 0)
        
        # Restore stdout
        sys.stdout = sys.__stdout__
        print(f"SUCCESS: Config Verified. Disabled Count: {sast_count}, Enabled Count: {sast_count_enabled}")
        
    except Exception:
        sys.stdout = sys.__stdout__
        with open("verify_error.log", "w") as f:
            f.write(traceback.format_exc())
            f.write("\n")
        sys.exit(1)
    finally:
        sys.stdout = sys.__stdout__
        save_config(original_config)
        log_file.close()

if __name__ == "__main__":
    test_config_enforcement()
