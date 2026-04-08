import sys
import os

# 1. Force UTF-8 to prevent Windows encoding errors
os.environ["PYTHONUTF8"] = "1"
# Disable metrics/updates to speed up and avoid network issues
os.environ["SEMGREP_SEND_METRICS"] = "off"
os.environ["SEMGREP_VERSION_CHECK"] = "off"

# 2. Mock 'resource' module for Windows (needed by some Semgrep versions)
try:
    import resource
except ImportError:
    import types
    class MockResource:
        def getrlimit(self, *args): return (0,0)
        def setrlimit(self, *args): pass
        RLIMIT_NOFILE = 0
    m = types.ModuleType("resource")
    m.getrlimit = MockResource().getrlimit
    m.setrlimit = MockResource().setrlimit
    m.RLIMIT_NOFILE = 0
    sys.modules["resource"] = m

# 3. Import and run Semgrep CLI
try:
    from semgrep.cli import cli
except ImportError:
    # If direct import fails, try pkg_resources style or print error
    print("ERROR: Could not import semgrep.cli. Is semgrep installed?", file=sys.stderr)
    sys.exit(1)

if __name__ == "__main__":
    # Ensure sys.argv[0] looks right
    sys.argv[0] = "semgrep"
    try:
        cli()
    except SystemExit as e:
        sys.exit(e.code)
    except Exception as e:
        print(f"CRITICAL: Semgrep wrapper failed: {e}", file=sys.stderr)
        sys.exit(1)
