from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import StreamingResponse, FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import os
import sys
import subprocess
import json
import tkinter as tk
from tkinter import filedialog
from pydantic import BaseModel

from core.engine import StreamingScanner
from core.db import init_db, get_history, delete_scan, get_scan
from core.reporter import generate_pdf
from core.config import load_config, save_config

app = FastAPI()

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Init DB
@app.on_event("startup")
async def startup_event():
    init_db()

# Mount Static API
app.mount("/static", StaticFiles(directory="static"), name="static")

@app.get("/")
def read_root():
    """Redirect to the dashboard"""
    return FileResponse("static/index.html")

scanner = StreamingScanner()

class ScanRequest(BaseModel):
    path: str

@app.post("/api/scan-stream")
async def scan_stream(request: ScanRequest):
    return StreamingResponse(
        scanner.scan_stream(request.path),
        media_type="text/event-stream"
    )

@app.get("/api/history")
def history_list(page: int = 1, limit: int = 10):
    from core.db import get_history, get_total_scans
    offset = (page - 1) * limit
    items = get_history(limit=limit, offset=offset)
    total = get_total_scans()
    return {
        "items": items,
        "total": total,
        "page": page,
        "limit": limit,
        "pages": (total + limit - 1) // limit
    }

@app.get("/api/history/{scan_id}")
def get_scan_detail(scan_id: int):
    from core.db import get_scan
    scan = get_scan(scan_id)
    if not scan:
        return JSONResponse({"error": "Not found"}, status_code=404)
    
    # Return matched format for renderResults
    return {
        "scan_info": {
            "scan_id": scan_id,
            "target": scan['target'],
            "timestamp": scan['timestamp'],
            **scan['stats']
        },
        "findings": scan['findings']
    }

@app.delete("/api/history/clear")
async def clear_history_endpoint():
    from core.db import clear_history
    try:
        if clear_history():
            return {"status": "success", "message": "History cleared successfully"}
        else:
            raise HTTPException(status_code=500, detail="Failed to clear history")
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/update-system")
async def update_system():
    log_msgs = []
    try:
        # 1. Robust Site-Packages Cleanup
        # Windows file locking often leaves "~" dirs. We must find and nuke them.
        import shutil
        import site
        
        # Determine site-packages path in venv
        target_dir = os.path.join(sys.prefix, 'Lib', 'site-packages')
        
        if os.path.exists(target_dir):
            log_msgs.append(f"Cleaning garbage in: {target_dir}")
            for item in os.listdir(target_dir):
                if item.startswith('~'):
                    path = os.path.join(target_dir, item)
                    try:
                        if os.path.isdir(path):
                            shutil.rmtree(path)
                        else:
                            os.remove(path)
                        log_msgs.append(f"Removed: {item}")
                    except Exception as e:
                        # If locked, try renaming to move it out of the way
                        try:
                            new_name = os.path.join(target_dir, f"DELETE_ME_{os.urandom(4).hex()}")
                            os.rename(path, new_name)
                            log_msgs.append(f"Renamed locked {item} -> {os.path.basename(new_name)}")
                        except Exception as rename_err:
                            log_msgs.append(f"Failed to remove {item}: {e}")

        # 2. Run PIP with environment flags
        # Set PIP_NO_INPUT=1 environment variable to be absolutely sure
        env = os.environ.copy()
        env["PIP_NO_INPUT"] = "1"
        
        # Helper to run pip command safely
        def run_pip(args):
            # args: list of arguments e.g. ["install", "foo"]
            cmd = [sys.executable, "-m", "pip"] + args
            return subprocess.run(
                cmd,
                capture_output=True, 
                text=True, 
                encoding='utf-8',
                errors='replace',
                env=env,
                stdin=subprocess.DEVNULL
            )

        # A. Update PIP - Ensure we have the latest pip to avoid warnings/issues
        proc_pip = run_pip(["install", "--upgrade", "--no-input", "pip"])
        
        # B. Safety Update - Never uninstall first in air-gapped systems!
        # Just run upgrade. If offline, it fails safely preserving the existing engine.
        
        # C. Fresh Install / Upgrade - Try to get the latest stable versions
        proc_semgrep = run_pip(["install", "--no-input", "--no-warn-script-location", "--upgrade", "semgrep"])
        proc_audit = run_pip(["install", "--no-input", "--no-warn-script-location", "--upgrade", "pip-audit"])

        # Check results
        if proc_semgrep.returncode == 0 and proc_audit.returncode == 0:
             # Verify versions
             ver_semgrep = run_pip(["show", "semgrep"])
             ver_audit = run_pip(["show", "pip-audit"])
             
             ver_msg = ""
             if ver_semgrep.returncode == 0:
                 for line in ver_semgrep.stdout.splitlines():
                     if line.startswith("Version:"): ver_msg += f"Semgrep: {line.split(': ')[1]} "
             if ver_audit.returncode == 0:
                 for line in ver_audit.stdout.splitlines():
                     if line.startswith("Version:"): ver_msg += f"| Pip-Audit: {line.split(': ')[1]}"

             # --- POST-UPDATE SMOKE TEST ---
             try:
                 import tempfile
                 # Create a dummy vuln file
                 with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as tmp:
                     tmp.write("import os\nos.system('ls')")
                     tmp_path = tmp.name
                 
                 # Run semgrep on it
                 # Use the direct executable similar to engine logic
                 # We try to find it in venv scripts
                 semgrep_exe = os.path.join(sys.prefix, "Scripts", "semgrep.exe")
                 if not os.path.exists(semgrep_exe):
                     semgrep_exe = "semgrep" # Fallback to path

                 semgrep_cmd = [semgrep_exe, "--config=p/python", "--json", tmp_path]
                 smoke_proc = subprocess.run(semgrep_cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', env=env)
                 
                 os.remove(tmp_path)
                 
                 if smoke_proc.returncode == 0:
                     try:
                         data = json.loads(smoke_proc.stdout)
                         if data.get("results"):
                             ver_msg += " | [Self-Test: OK]"
                         else:
                             ver_msg += " | [Self-Test: PASSED (No findings, but ran)]"
                     except:
                         ver_msg += " | [Self-Test: WARN (Bad JSON)]"
                 else:
                     ver_msg += f" | [Self-Test: FAILED (Exit {smoke_proc.returncode})]"
                     
             except Exception as e:
                 ver_msg += f" | [Self-Test: ERROR {str(e)}]"

             # --- POST-UPDATE ENGINE HEALTH CHECK ---
             # Immediately verify all engines are responding after the update
             engine_health = health_check()
             health_summary = " | ".join([
                 f"{e['name'].split(' ')[0]}: {'✓' if e['status']=='ok' else '✗ '+e.get('detail','broken')}"
                 for e in engine_health["engines"]
             ])
             
             return {"status": "success", "message": f"Updates installed successfully! {ver_msg} | Engine Check: {health_summary}", "health": engine_health}
        else:
             err_msg = ""
             if proc_semgrep.returncode != 0: 
                 err_msg += f"Semgrep install failed (Exit {proc_semgrep.returncode}): {proc_semgrep.stderr or proc_semgrep.stdout} "
             if proc_audit.returncode != 0: 
                 err_msg += f"Pip-Audit install failed (Exit {proc_audit.returncode}): {proc_audit.stderr or proc_audit.stdout}"
             
             return {"status": "error", "message": f"Update failed. {err_msg} | Cleanup: {'; '.join(log_msgs)}"}
            
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"{str(e)} | Logs: {'; '.join(log_msgs)}")

@app.delete("/api/history/{scan_id}")
def history_delete(scan_id: int):
    success = delete_scan(scan_id)
    return {"success": success}

from typing import List

class BulkDeleteRequest(BaseModel):
    ids: List[int]

@app.post("/api/history/bulk-delete")
def history_bulk_delete(req: BulkDeleteRequest):
    from core.db import delete_scans
    count = delete_scans(req.ids)
    return {"deleted": count}

@app.post("/api/report")
async def create_report(request: Request):
    """Legacy/Direct PDF generation from JSON payload"""
    data = await request.json()
    output_pdf = "Security_Report.pdf"
    generate_pdf(data, output_pdf)
    return FileResponse(output_pdf, media_type='application/pdf', filename=output_pdf)

@app.get("/api/report/{scan_id}")
def create_report_from_history(scan_id: int):
    """Generate PDF from saved history"""
    scan = get_scan(scan_id)
    if not scan:
        return JSONResponse({"error": "Scan not found"}, status_code=404)
    
    # Reconstruct data format expected by reporter
    data = {
        "success": True,
        "scan_info": {
            "target": scan['target'],
            "timestamp": scan['timestamp'],
            **scan['stats']
        },
        "findings": scan['findings']
    }
    output_pdf = f"Report_{scan_id}.pdf"
    generate_pdf(data, output_pdf)
    return FileResponse(output_pdf, media_type='application/pdf', filename=output_pdf)

@app.get("/api/stats")
def get_stats():
    from core.db import get_dashboard_stats
    return get_dashboard_stats()

@app.get("/api/browse")
def browse_path(type: str = "folder"):
    try:
        import subprocess
        import sys
        
        # Use a separate process for the dialog to avoid crashing the asyncio loop
        dialog_script = os.path.join("utils", "dialogs.py")
        cmd = [sys.executable, dialog_script, type]
        
        result = subprocess.run(cmd, capture_output=True, text=True)
        path = result.stdout.strip()
        
        return {"path": path}
    except Exception as e:
        return {"error": str(e)}

@app.get("/api/health")
def health_check():
    """
    Verifica attiva lo stato di tutti i motori di scansione.
    Usato dalla UI per il pannello 'Engine Status' e chiamato automaticamente dopo ogni update.
    """
    import shutil
    env = os.environ.copy()
    env["PYTHONUTF8"] = "1"

    base_dir = os.path.dirname(os.path.abspath(__file__))
    venv_scripts = os.path.join(base_dir, "venv", "Scripts")

    def check_engine(cmd, name):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=10)
            if r.returncode == 0:
                version = (r.stdout or r.stderr).strip().splitlines()[0]
                return {"name": name, "status": "ok", "version": version}
            else:
                return {"name": name, "status": "error", "version": None, "detail": (r.stderr or r.stdout).strip()[:200]}
        except FileNotFoundError:
            return {"name": name, "status": "missing", "version": None, "detail": f"{cmd[0]} not found"}
        except Exception as e:
            return {"name": name, "status": "error", "version": None, "detail": str(e)}

    semgrep_exe = os.path.join(venv_scripts, "semgrep.exe")
    pip_audit_exe = os.path.join(venv_scripts, "pip-audit.exe")
    trivy_exe = os.path.join(base_dir, "trivy.exe")
    gitleaks_exe = os.path.join(base_dir, "gitleaks.exe")

    results = [
        check_engine([semgrep_exe, "--version"], "Semgrep (SAST)"),
        check_engine([pip_audit_exe, "--version"], "pip-audit (SCA)"),
        check_engine([trivy_exe, "--version"], "Trivy (IaC/Container)"),
        check_engine([gitleaks_exe, "version"], "Gitleaks (Secrets)"),
    ]

    all_ok = all(r["status"] == "ok" for r in results)
    return {
        "overall": "ok" if all_ok else "degraded",
        "engines": results
    }




@app.get("/api/config")
async def get_config():
    return load_config()

@app.post("/api/config")
async def update_config(request: Request):
    try:
        data = await request.json()
        new_conf = save_config(data)
        return {"status": "success", "config": new_conf}
    except Exception as e:
        return JSONResponse(status_code=500, content={"error": str(e)})

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
