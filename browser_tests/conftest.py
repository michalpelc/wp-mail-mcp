# Reuse the production-secret scrubbing and synthetic origin of the offline suite.
from pathlib import Path
exec((Path(__file__).resolve().parents[1] / 'tests' / 'conftest.py').read_text().replace("Path(__file__).resolve().parents[1]", "Path(__file__).resolve().parents[1]"))
