from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from scanner import SecurityScanner
import uvicorn
import os
import tkinter as tk
from tkinter import filedialog

app = FastAPI(title="Security Agent Pro")

# Initialize scanner
scanner = SecurityScanner()

# Request Models
class ScanRequest(BaseModel):
    path: str

class ScanResponse(BaseModel):
    success: bool
    results: dict
    error: str = None

# Static mount (Frontend)
# Ensure the directory exists before mounting, though we created it.
static_path = os.path.join(os.path.dirname(__file__), "static")
app.mount("/dashboard", StaticFiles(directory=static_path, html=True), name="static")

@app.get("/")
def read_root():
    return {"message": "Security Agent API is running. Go to /dashboard/index.html"}

@app.get("/api/browse")
def browse_folder():
    """Opens a native folder picker dialog on the server (user's machine)."""
    try:
        # Create hidden root window
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True) # Try to bring into focus
        
        # Open dialog
        folder_selected = filedialog.askdirectory()
        
        root.destroy()
        return {"path": folder_selected}
    except Exception as e:
        return {"error": str(e)}

@app.get("/api/browse-file")
def browse_file():
    """Opens a native file picker dialog on the server."""
    try:
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)
        
        file_selected = filedialog.askopenfilename()
        
        root.destroy()
        return {"path": file_selected}
    except Exception as e:
        return {"error": str(e)}

@app.post("/api/scan", response_model=ScanResponse)
def run_scan(request: ScanRequest):
    data = scanner.scan_directory(request.path)
    if "error" in data and not data.get("success"):
        return ScanResponse(success=False, results={}, error=data["error"])
    
    return ScanResponse(success=True, results=data)

@app.post("/api/report")
def download_report(scan_data: dict):
    from fastapi.responses import FileResponse
    from reporter import generate_pdf
    import tempfile
    
    try:
        tmp_dir = tempfile.gettempdir()
        report_path = os.path.join(tmp_dir, "Security_Report.pdf")
        
        generate_pdf(scan_data, report_path)
        
        return FileResponse(
            report_path, 
            media_type='application/pdf', 
            filename="Security_Assessment_Report.pdf"
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@app.post("/api/update")
def update_rules():
    msg = scanner.update_rules()
    return {"status": msg}

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)
