"""Keep browser fixtures isolated from all real credentials."""
import os
import sys
from pathlib import Path
for key in list(os.environ):
    if key.startswith(("WP_", "MCP_OWNER_")):
        os.environ.pop(key)
os.environ["WP_PUBLIC_BASE_URL"] = "https://mail-bridge.example.invalid"
root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "src"))
sys.path.insert(0, str(root / "tests"))
