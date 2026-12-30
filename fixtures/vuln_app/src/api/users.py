"""Benchmark user API containing intentional vulnerabilities AND safe control endpoints."""

import logging
import sqlite3
from fastapi import APIRouter, Depends, Request

router = APIRouter()
logger = logging.getLogger(__name__)


def get_current_user():
    return {"id": 1, "role": "user"}


def get_db():
    return sqlite3.connect(":memory:")


# TRUE POSITIVE 1: SQL Injection (f-string into execute)
@router.get("/users/search")
def search_users(username: str):
    conn = get_db()
    cursor = conn.cursor()
    query = f"SELECT id, email FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchall()


# TRUE POSITIVE 2: Missing Auth / IDOR on sensitive DELETE endpoint
@router.delete("/users/{user_id}")
def delete_user_record(user_id: int):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
    conn.commit()
    return {"deleted": user_id}


# TRUE POSITIVE 3: Mass Assignment + Sensitive Logging
@router.post("/users/update")
def update_user_profile(request: Request, payload: dict):
    user = type("UserObj", (), {"role": "user", "email": ""})()
    password = payload.get("password", "")
    logger.info(f"Updating user with password={password}")
    for key, value in payload.items():
        setattr(user, key, value)
    return {"updated": True}


# TRUE NEGATIVE 1 (SAFE): Parameterized SQL + Auth dependency
@router.get("/users/safe/{user_id}")
def get_user_safe(user_id: int, current_user=Depends(get_current_user)):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id, email FROM users WHERE id = ?", (user_id,))
    return {"viewer": current_user["id"], "row": cursor.fetchone()}
