"""One-command demo: python demo.py

Creates .venv if needed, installs the pinned packages, then runs the demo.
Only the first install needs a package index. The demo data is all local.
"""
import os
import subprocess
import sys
import venv
from pathlib import Path

root = Path(__file__).resolve().parent
env_dir = root / ".venv"
python = env_dir / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

if not python.exists():
    print("Creating .venv ...", flush=True)
    venv.create(env_dir, with_pip=True)

subprocess.run([python, "-m", "pip", "install", "-q", "--disable-pip-version-check",
                "-r", "requirements.txt"], cwd=root, check=True)
subprocess.run([python, "-m", "kevassets.demo"], cwd=root, check=True)
