from pathlib import Path
import os
import sys
# Never let local fixtures inherit a real service origin or real credentials.
for key in list(os.environ):
    if key.startswith(('WP_', 'MCP_OWNER_')):
        os.environ.pop(key)
os.environ['WP_PUBLIC_BASE_URL']='https://mail-bridge.example.invalid'
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'src'))
