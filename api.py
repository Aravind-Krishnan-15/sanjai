"""Optional JSON API for IntraSocial; run with uvicorn api:app."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

import app as core


core.init_db()
app = FastAPI(title="IntraSocial API", version="1.0.0", description="Internal profiles, posts, comments, and integration status.")
TOKEN_SECRET = os.environ.get("INTRASOCIAL_TOKEN_SECRET") or secrets.token_bytes(32).hex()


class LoginBody(BaseModel):
    username: str = Field(min_length=1, max_length=24)
    password: str = Field(min_length=1, max_length=256)


class PostBody(BaseModel):
    body: str = Field(min_length=1, max_length=1000)


class CommentBody(BaseModel):
    body: str = Field(min_length=1, max_length=500)


def issue_token(user_id: int) -> str:
    payload = base64.urlsafe_b64encode(json.dumps({"sub": user_id, "exp": int(time.time()) + 3600}, separators=(",", ":")).encode()).rstrip(b"=")
    signature = hmac.new(TOKEN_SECRET.encode(), payload, hashlib.sha256).digest()
    return payload.decode() + "." + base64.urlsafe_b64encode(signature).rstrip(b"=").decode()


def current_user(authorization: Annotated[str | None, Header()] = None) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Sign in to use this endpoint.")
    try:
        payload_text, signature_text = authorization[7:].split(".", 1)
        payload = payload_text.encode()
        signature = base64.urlsafe_b64decode(signature_text + "=" * (-len(signature_text) % 4))
        expected = hmac.new(TOKEN_SECRET.encode(), payload, hashlib.sha256).digest()
        data = json.loads(base64.urlsafe_b64decode(payload_text + "=" * (-len(payload_text) % 4)))
        if not hmac.compare_digest(signature, expected) or data["exp"] < time.time():
            raise ValueError("expired or invalid")
        user = core.get_user(int(data["sub"]))
        if not user:
            raise ValueError("account no longer exists")
        return user.__dict__
    except Exception:
        raise HTTPException(401, "The access token is invalid or expired.") from None


@app.post("/api/v1/auth/login")
async def login(body: LoginBody):
    user = core.authenticate(body.username, body.password)
    if not user:
        raise HTTPException(401, "Username or password was not recognized.")
    return {"access_token": issue_token(user.id), "token_type": "bearer", "expires_in": 3600,
            "user": {"id": user.id, "username": user.username, "display_name": user.display_name}}


@app.get("/api/v1/profiles/me")
async def my_profile(user: Annotated[dict, Depends(current_user)]):
    return user


@app.get("/api/v1/profiles/{username}")
async def profile(username: str, user: Annotated[dict, Depends(current_user)]):
    with core.db() as con:
        row = con.execute("SELECT id,username,display_name,bio FROM users WHERE username=?", (username.lower(),)).fetchone()
    if not row:
        raise HTTPException(404, "Profile not found.")
    return dict(row)


@app.get("/api/v1/posts")
async def posts(user: Annotated[dict, Depends(current_user)], limit: int = 20, before_id: int | None = None):
    limit = max(1, min(limit, 100))
    with core.db() as con:
        query = """SELECT p.id,p.author_id,u.username,u.display_name,p.body,p.created_at FROM posts p
                   JOIN users u ON u.id=p.author_id"""
        if before_id is not None:
            rows = con.execute(query + " WHERE p.id<? ORDER BY p.id DESC LIMIT ?", (before_id, limit)).fetchall()
        else:
            rows = con.execute(query + " ORDER BY p.id DESC LIMIT ?", (limit,)).fetchall()
    return {"items": [dict(r) for r in rows], "next_before_id": rows[-1]["id"] if rows else None}


@app.post("/api/v1/posts", status_code=201)
async def create_post(body: PostBody, user: Annotated[dict, Depends(current_user)]):
    try:
        core.create_post(body.body, user["id"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return {"status": "created"}


@app.get("/api/v1/posts/{post_id}/comments")
async def comments(post_id: int, user: Annotated[dict, Depends(current_user)]):
    with core.db() as con:
        if not con.execute("SELECT 1 FROM posts WHERE id=?", (post_id,)).fetchone():
            raise HTTPException(404, "Post not found.")
        rows = con.execute("SELECT c.id,c.post_id,c.author_id,u.display_name,c.body,c.created_at FROM comments c JOIN users u ON u.id=c.author_id WHERE c.post_id=? ORDER BY c.id", (post_id,)).fetchall()
    return [dict(r) for r in rows]


@app.post("/api/v1/posts/{post_id}/comments", status_code=201)
async def add_comment(post_id: int, body: CommentBody, user: Annotated[dict, Depends(current_user)]):
    with core.db() as con:
        if not con.execute("SELECT 1 FROM posts WHERE id=?", (post_id,)).fetchone():
            raise HTTPException(404, "Post not found.")
    try:
        core.create_comment(body.body, post_id, user["id"])
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    return {"status": "created"}


@app.get("/api/v1/integrations/status")
async def integrations(user: Annotated[dict, Depends(current_user)]):
    return await asyncio.gather(core.fetch_integration_status("People directory"), core.fetch_integration_status("Team calendar"))
