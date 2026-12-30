"""Benchmark file access, shell execution, deserialization, SSRF, and JWT auth module."""

import os
import subprocess
from pathlib import Path
import jwt
import requests
import yaml
from fastapi import APIRouter

router = APIRouter()
BASE_UPLOAD_DIR = Path("/var/app/uploads")

# TRUE POSITIVE: Hardcoded Secret
JWT_SECRET = "prod_super_secret_signing_key_9876543210"


# TRUE POSITIVE: OS Command Injection via shell=True
@router.post("/admin/ping")
def ping_host(host: str):
    out = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
    return {"output": out}


# TRUE POSITIVE: Path Traversal
@router.get("/files/download")
def download_file(filename: str):
    target = os.path.join("/var/app/uploads", filename)
    with open(target, "r", encoding="utf-8") as fh:
        return {"content": fh.read()}


# TRUE POSITIVE: Unsafe YAML deserialization
@router.post("/config/import")
def import_yaml_config(raw_yaml: str):
    parsed = yaml.load(raw_yaml)
    return {"keys": list(parsed.keys()) if isinstance(parsed, dict) else []}


# TRUE POSITIVE: SSRF
@router.get("/proxy/fetch")
def fetch_remote_preview(target_url: str):
    resp = requests.get(target_url, timeout=5)
    return {"status": resp.status_code, "length": len(resp.text)}


# TRUE POSITIVE: Disabled JWT signature verification
def decode_session_token(token: str):
    return jwt.decode(token, options={"verify_signature": False})


# TRUE NEGATIVE (SAFE): Safe subprocess without shell=True
def list_uploads_safe(subdir: str):
    return subprocess.run(["ls", "-la", subdir], shell=False, capture_output=True, text=True)


# TRUE NEGATIVE (SAFE): Safe YAML loader
def load_yaml_safe(raw_yaml: str):
    return yaml.safe_load(raw_yaml)


# TRUE NEGATIVE (SAFE): Validated path containment
@router.get("/files/safe")
def read_file_safe(filename: str):
    base = BASE_UPLOAD_DIR.resolve()
    candidate = (base / filename).resolve()
    candidate.relative_to(base)
    with open(candidate, "r", encoding="utf-8") as fh:
        return {"content": fh.read()}
