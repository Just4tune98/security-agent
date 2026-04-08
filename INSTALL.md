# SyntaX Security Agent - Installation & Deployment Guide

This guide details how to deploy the **SyntaX Security Agent (Enterprise V2.2)** on a new Windows server.

## 📋 Prerequisites

*   **Operating System**: Windows Server 2019/2022 or Windows 10/11.
*   **Python**: Version **3.10** or higher.
*   **Administrator Access**: Required for installing dependencies.

## 🚀 Installation Steps

### 1. File Transfer
Copy the entire `security-agent` project directory to the target server.
> **Tip**: Avoid extremely long paths (e.g., maintain `C:\Tools\security-agent`) to prevent Windows path length limits.

### 2. Python Environment Setup
It is recommended to recreate the virtual environment to ensure compatibility.

1.  Open **Command Prompt (cmd)** or **PowerShell** in the project folder.
2.  Delete the existing `venv` folder (if present).
3.  Create a fresh virtual environment:
    ```cmd
    python -m venv venv
    ```
4.  Activate the environment:
    ```cmd
    .\venv\Scripts\activate
    ```

### 3. Install Dependencies
With the virtual environment activated, install the required libraries:

```cmd
pip install -r requirements.txt
```

> **Critical**: This installs `fastapi`, `uvicorn`, `semgrep`, `pip-audit`, and other core libraries.

### 4. External Binaries Configuration
The tool relies on some external executables:

*   **Trivy**: Ensure `trivy.exe` is present in the **root directory** of the project. If not, download the latest version from GitHub Releases and place it there.
*   **Semgrep/Pip-Audit**: These are installed automatically via pip in step 3.

### 5. Configuration Check
Ensure the following folders/files exist:
*   `rules/` - Contains `enterprise.yaml` and `critical_overrides.yaml`.
*   `static/` - Contains the Web UI (`index.html`).
*   `core/` - Contains the backend logic.

---

## ▶️ Running the Agent

### Option A: Local / Development
Simply double-click the `run.bat` file.
*   **URL**: `http://127.0.0.1:8000`

### Option B: Server / Production Deployment
To make the agent accessible from other machines on the network, run the following command from the enabled `venv`:

```cmd
uvicorn main:app --host 0.0.0.0 --port 8000 --workers 1
```

*   **URL**: `http://<SERVER_IP>:8000`

---

## 🛠️ Troubleshooting

**"UnicodeEncodeError" / Encoding Issues:**
If scans fail with encoding errors on Windows, ensure the system environment variable `PYTHONUTF8` is set to `1`, or run:
```cmd
set PYTHONUTF8=1
```
before starting the agent. (Note: The internal engine already attempts to handle this, but server-wide settings are safer).

**"Semgrep not found":**
Ensure you are launching the application using the **python inside the venv** (`venv\Scripts\python.exe`).
