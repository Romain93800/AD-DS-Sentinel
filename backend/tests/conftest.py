import os
import tempfile

# Isolated data directory for the whole test session (never the real backend/data)
os.environ["ADS_DATA_DIR"] = tempfile.mkdtemp(prefix="adsentinel-tests-")
os.environ.setdefault("ADS_POWERSHELL_PATH", "/nonexistent/pwsh")  # tests never run PowerShell
