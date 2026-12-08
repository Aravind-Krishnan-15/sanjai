from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import uuid
import secrets
import sqlite3
import time
from dataclasses import dataclass
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Iterator

import streamlit as st
import streamlit.components.v1 as components


ROOT = Path(__file__).resolve().parent
DB_PATH = Path(os.environ.get("INTRASOCIAL_DB", str(ROOT / "intrasocial.db")))
auth_bridge = components.declare_component("intrasocial_auth", path=str(ROOT / "auth_component"))


@dataclass
class User:
    id: int
    username: str
    display_name: str
    bio: str = ""


@dataclass
class Post:
    id: int
    author_id: int
    body: str
    created_at: str


@dataclass
class Comment:
    id: int
    post_id: int
    author_id: int
    body: str
    created_at: str


@dataclass
class Message:
    id: int
    thread_id: str
    sender_id: int
    recipient_id: int
    envelope: str
    created_at: str


@contextmanager
def db() -> Iterator[sqlite3.Connection]:
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()


def init_db() -> None:
    with db() as con:
        con.executescript("""
        PRAGMA journal_mode = WAL;
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL, bio TEXT NOT NULL DEFAULT '',
            password_hash TEXT NOT NULL, password_salt TEXT NOT NULL,
            public_key TEXT, encrypted_private_key TEXT, key_salt TEXT
        );
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY, author_id INTEGER NOT NULL REFERENCES users(id),
            body TEXT NOT NULL, created_at TEXT NOT NULL,
            media_path TEXT NOT NULL DEFAULT '', media_type TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS comments (
            id INTEGER PRIMARY KEY, post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            author_id INTEGER NOT NULL REFERENCES users(id), body TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS post_likes (
            post_id INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            PRIMARY KEY(post_id, user_id)
        );
        CREATE TABLE IF NOT EXISTS messages (
            id INTEGER PRIMARY KEY, thread_id TEXT NOT NULL,
            sender_id INTEGER NOT NULL REFERENCES users(id), recipient_id INTEGER NOT NULL REFERENCES users(id),
            envelope TEXT NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS login_sessions (
            token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            expires_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS posts_created ON posts(id DESC);
        CREATE INDEX IF NOT EXISTS comments_post ON comments(post_id, id);
        CREATE INDEX IF NOT EXISTS messages_recipient ON messages(recipient_id, id);
        """)
        columns = {r[1] for r in con.execute("PRAGMA table_info(posts)")}
        if "media_path" not in columns: con.execute("ALTER TABLE posts ADD COLUMN media_path TEXT NOT NULL DEFAULT ''")
        if "media_type" not in columns: con.execute("ALTER TABLE posts ADD COLUMN media_type TEXT NOT NULL DEFAULT ''")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def require_login(fn: Callable) -> Callable:
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "user" not in st.session_state:
            st.info("Sign in to continue.")
            return None
        return fn(*args, **kwargs)
    return wrapper


def validate_text(limit: int = 2000) -> Callable:
    def decorate(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(text: str, *args, **kwargs):
            value = " ".join(text.strip().split())
            if not value or len(value) > limit:
                raise ValueError(f"Please enter 1–{limit} characters.")
            return fn(value, *args, **kwargs)
        return wrapper
    return decorate


def password_digest(password: str, salt_hex: str | None = None) -> tuple[str, str]:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return digest.hex(), salt.hex()


def get_user(uid: int) -> User | None:
    with db() as con:
        row = con.execute("SELECT id,username,display_name,bio FROM users WHERE id=?", (uid,)).fetchone()
    return User(**dict(row)) if row else None


def create_account(username: str, display_name: str, password: str) -> None:
    username = username.strip().lower()
    if len(username) < 3 or len(username) > 24 or not username.replace("_", "").isalnum():
        raise ValueError("Username must be 3–24 letters, numbers, or underscores.")
    if len(display_name.strip()) < 2 or len(password) < 10:
        raise ValueError("Use a display name and a password with at least 10 characters.")
    digest, salt = password_digest(password)
    with db() as con:
        con.execute("INSERT INTO users(username,display_name,password_hash,password_salt) VALUES(?,?,?,?)",
                    (username, display_name.strip()[:60], digest, salt))


def authenticate(username: str, password: str) -> User | None:
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE username=?", (username.strip().lower(),)).fetchone()
    if not row:
        # Keep unknown-user and wrong-password response paths similar.
        password_digest(password, "00" * 16)
        return None
    candidate, _ = password_digest(password, row["password_salt"])
    if not hmac.compare_digest(candidate, row["password_hash"]):
        return None
    return User(row["id"], row["username"], row["display_name"], row["bio"])


def create_login_session(user_id: int) -> str:
    token = secrets.token_urlsafe(36)
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as con:
        con.execute("DELETE FROM login_sessions WHERE expires_at < ?", (int(time.time()),))
        con.execute("INSERT INTO login_sessions(token_hash,user_id,expires_at) VALUES(?,?,?)",
                    (token_hash, user_id, int(time.time()) + 30 * 24 * 60 * 60))
    return token


def user_from_session(token: str) -> User | None:
    if not token or len(token) > 128:
        return None
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    with db() as con:
        row = con.execute("SELECT u.id,u.username,u.display_name,u.bio FROM login_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>=?",
                          (token_hash, int(time.time()))).fetchone()
    return User(**dict(row)) if row else None


def revoke_login_session(token: str) -> None:
    if token:
        with db() as con:
            con.execute("DELETE FROM login_sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))


def create_post(body: str, author_id: int, media_path: str = "", media_type: str = "") -> None:
    body = " ".join(body.strip().split())
    if len(body) > 1000 or (not body and not media_path):
        raise ValueError("Add text or attach a photo/video before sharing.")
    with db() as con:
        con.execute("INSERT INTO posts(author_id,body,created_at,media_path,media_type) VALUES(?,?,?,?,?)", (author_id, body, now(), media_path, media_type))

def edit_post(post_id: int, author_id: int, body: str) -> None:
    with db() as con: con.execute("UPDATE posts SET body=? WHERE id=? AND author_id=?", (body.strip()[:1000], post_id, author_id))

def delete_post(post_id: int, author_id: int) -> None:
    with db() as con:
        row = con.execute("SELECT media_path FROM posts WHERE id=? AND author_id=?", (post_id, author_id)).fetchone()
        if row:
            con.execute("DELETE FROM posts WHERE id=? AND author_id=?", (post_id, author_id))
            if row["media_path"]:
                try: (ROOT / row["media_path"]).unlink(missing_ok=True)
                except OSError: pass


@validate_text(500)
def create_comment(body: str, post_id: int, author_id: int) -> None:
    with db() as con:
        con.execute("INSERT INTO comments(post_id,author_id,body,created_at) VALUES(?,?,?,?)",
                    (post_id, author_id, body, now()))


def feed_pages(page_size: int = 12, viewer_id: int | None = None) -> Iterator[list[sqlite3.Row]]:
    """Yield a bounded number of feed rows at a time rather than loading the full feed."""
    offset = 0
    while True:
        with db() as con:
            page = con.execute("""SELECT p.*,u.username,u.display_name,
              (SELECT COUNT(*) FROM post_likes l WHERE l.post_id=p.id) AS like_count,
              EXISTS(SELECT 1 FROM post_likes l WHERE l.post_id=p.id AND l.user_id=?) AS liked_by_me
              FROM posts p JOIN users u ON u.id=p.author_id
              ORDER BY p.id DESC LIMIT ? OFFSET ?""",
                               (viewer_id, page_size, offset)).fetchall()
        if not page:
            return
        yield page
        offset += len(page)


def toggle_post_like(post_id: int, user_id: int) -> None:
    with db() as con:
        existing = con.execute("SELECT 1 FROM post_likes WHERE post_id=? AND user_id=?", (post_id, user_id)).fetchone()
        if existing:
            con.execute("DELETE FROM post_likes WHERE post_id=? AND user_id=?", (post_id, user_id))
        else:
            con.execute("INSERT INTO post_likes(post_id,user_id,created_at) VALUES(?,?,?)", (post_id, user_id, now()))


async def fetch_integration_status(name: str, delay: float = 0.04) -> dict[str, str]:
    """Async placeholder for a configured internal directory/calendar API integration."""
    await asyncio.sleep(delay)
    return {"service": name, "status": "Ready to connect"}


def send_direct_message(sender_id: int, recipient_id: int, text: str) -> None:
    text = text.strip()
    if sender_id == recipient_id:
        raise ValueError("Choose another account to start a private chat.")
    if not text or len(text) > 2000:
        raise ValueError("Messages must contain 1–2,000 characters.")
    thread_id = f"{min(sender_id, recipient_id)}:{max(sender_id, recipient_id)}"
    with db() as con:
        recipient = con.execute("SELECT 1 FROM users WHERE id=?", (recipient_id,)).fetchone()
        if not recipient:
            raise ValueError("That account is no longer available.")
        con.execute("INSERT INTO messages(thread_id,sender_id,recipient_id,envelope,created_at) VALUES(?,?,?,?,?)",
                     (thread_id, sender_id, recipient_id, json.dumps({"text": text}, ensure_ascii=False), now()))


def load_direct_messages(viewer_id: int, peer_id: int, limit: int = 100) -> list[sqlite3.Row]:
    if viewer_id == peer_id:
        return []
    thread_id = f"{min(viewer_id, peer_id)}:{max(viewer_id, peer_id)}"
    with db() as con:
        rows = con.execute("""SELECT m.*,u.display_name AS sender_name
            FROM messages m JOIN users u ON u.id=m.sender_id
            WHERE m.thread_id=? AND ((m.sender_id=? AND m.recipient_id=?)
                 OR (m.sender_id=? AND m.recipient_id=?))
            ORDER BY m.id DESC LIMIT ?""",
            (thread_id, viewer_id, peer_id, peer_id, viewer_id, max(1, min(limit, 500)))).fetchall()
    return list(reversed(rows))


def auth_view() -> None:
    st.markdown("## IntraSocial")
    st.caption("Open to everyone with the link · No invitation needed")
    signup_tab, login_tab = st.tabs(["Join IntraSocial", "Sign in"])
    with signup_tab:
        st.write("Create a free account to join the community.")
        with st.form("signup"):
            display = st.text_input("Name")
            username = st.text_input("Username", help="3–24 letters, numbers, or underscores")
            password = st.text_input("Password", type="password", help="At least 10 characters")
            submitted = st.form_submit_button("Create account", type="primary", use_container_width=True)
        if submitted:
            try:
                create_account(username, display, password)
                st.success("Account created. Open Sign in to continue.")
            except sqlite3.IntegrityError:
                st.error("That username is already in use.")
            except ValueError as exc:
                st.error(str(exc))
    with login_tab:
        with st.form("login"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign in", use_container_width=True)
        if submitted:
            user = authenticate(username, password)
            if user:
                st.session_state.user = user.__dict__
                st.session_state.auth_token = create_login_session(user.id)
                st.rerun()
            st.error("That username and password combination was not recognized.")


@require_login
def app_view() -> None:
    me = User(**st.session_state.user)
    with st.sidebar:
        st.markdown("### IntraSocial")
        st.write(f"Signed in as **{me.display_name}**")
        page = st.radio("Navigate", ["Home", "Messages", "Profile", "About"], label_visibility="collapsed")
        if st.button("Sign out", use_container_width=True):
            revoke_login_session(st.session_state.get("auth_token", ""))
            st.session_state.auth_token_to_clear = True
            del st.session_state.user
            st.session_state.pop("auth_token", None)
            st.rerun()

    if page == "Home":
        st.title("Your community")
        st.caption("Share an update with your team.")
        with st.form("new_post", clear_on_submit=True):
            body = st.text_area("What's happening?", max_chars=1000, label_visibility="collapsed", placeholder="Share a photo, video, or thought…")
            media = st.file_uploader("Add a photo or video", type=["png","jpg","jpeg","webp","gif","mp4","webm","mov"], accept_multiple_files=False)
            if media:
                if media.type.startswith("video/"):
                    st.video(media.getvalue(), format=media.type)
                else:
                    st.image(media.getvalue(), use_container_width=True)
            posted = st.form_submit_button("Share update", type="primary")
        if posted:
            try:
                saved_path = ""; media_type = ""
                if media:
                    if media.size > 25 * 1024 * 1024: raise ValueError("Media must be under 25 MB.")
                    media_dir = ROOT / "media"; media_dir.mkdir(exist_ok=True)
                    suffix = Path(media.name).suffix.lower(); saved_path = f"media/{uuid.uuid4().hex}{suffix}"
                    (ROOT / saved_path).write_bytes(media.getvalue()); media_type = media.type or ""
                create_post(body, me.id, saved_path, media_type)
                st.rerun()
            except ValueError as exc:
                st.error(str(exc))
        st.divider()
        count = 0
        for page_rows in feed_pages(viewer_id=me.id):
            for post in page_rows:
                count += 1
                with st.container(border=True):
                    st.markdown(f"**{post['display_name']}** · @{post['username']}")
                    st.caption(post["created_at"].replace("T", " ").replace("+00:00", " UTC"))
                    st.write(post["body"])
                    if post["media_path"] and (ROOT / post["media_path"]).is_file():
                        fp = ROOT / post["media_path"]
                        media_bytes = fp.read_bytes()
                        if post["media_type"].startswith("video/"): st.video(media_bytes, format=post["media_type"])
                        else: st.image(media_bytes, use_container_width=True)
                    like_label = f"♥ Liked · {post['like_count']}" if post["liked_by_me"] else f"♡ Like · {post['like_count']}"
                    if st.button(like_label, key=f"like_{post['id']}", type="primary" if post["liked_by_me"] else "secondary"):
                        toggle_post_like(post["id"], me.id)
                        st.rerun()
                    if post["author_id"] == me.id:
                        c1,c2=st.columns(2)
                        if c1.button("Edit post", key=f"edit_{post['id']}"):
                            st.session_state[f"editing_{post['id']}"]=True
                        if c2.button("Delete", key=f"delete_{post['id']}"):
                            delete_post(post["id"], me.id); st.rerun()
                        if st.session_state.get(f"editing_{post['id']}"):
                            with st.form(f"editform_{post['id']}"):
                                updated=st.text_area("Edit text", value=post["body"], max_chars=1000)
                                if st.form_submit_button("Save changes"):
                                    edit_post(post["id"], me.id, updated); st.session_state.pop(f"editing_{post['id']}",None); st.rerun()
                    with db() as con:
                        comments = con.execute("SELECT c.*,u.display_name FROM comments c JOIN users u ON u.id=c.author_id WHERE post_id=? ORDER BY c.id", (post["id"],)).fetchall()
                    for c in comments:
                        st.caption(f"{c['display_name']}: {c['body']}")
                    with st.form(f"comment_{post['id']}", clear_on_submit=True):
                        text = st.text_input("Add a comment", max_chars=500)
                        if st.form_submit_button("Comment"):
                            try:
                                create_comment(text, post["id"], me.id)
                                st.rerun()
                            except ValueError as exc:
                                st.error(str(exc))
        if not count:
            st.info("No updates yet. Share the first one.")

    elif page == "Messages":
        messages_view(me)
    elif page == "Profile":
        st.title("Your profile")
        with st.form("profile"):
            name = st.text_input("Display name", value=me.display_name, max_chars=60)
            bio = st.text_area("About you", value=me.bio, max_chars=300)
            if st.form_submit_button("Save profile", type="primary"):
                if len(name.strip()) < 2:
                    st.error("Please enter a display name.")
                else:
                    with db() as con:
                        con.execute("UPDATE users SET display_name=?,bio=? WHERE id=?", (name.strip(), bio.strip(), me.id))
                    st.session_state.user = get_user(me.id).__dict__
                    st.success("Profile saved.")
    else:
        st.title("About IntraSocial")
        st.write("A simple internal social space for team updates and private conversations.")
        st.subheader("Integrations")
        statuses = asyncio.run(_integration_statuses())
        for status in statuses:
            st.caption(f"{status['service']} · {status['status']}")


async def _integration_statuses() -> list[dict[str, str]]:
    return await asyncio.gather(fetch_integration_status("People directory"), fetch_integration_status("Team calendar"))


@st.fragment(run_every=2)
@require_login
def messages_view(me: User) -> None:
    st.title("Private messages")
    st.caption("Private one-to-one chats with people in your community.")
    with db() as con:
        people = con.execute("SELECT id,username,display_name FROM users WHERE id<>? ORDER BY display_name", (me.id,)).fetchall()
    contacts = [dict(p) for p in people]
    if not contacts:
        st.info("No other accounts yet. Ask a friend to join, then you can message them here.")
        return
    with st.container(border=True):
        selected = st.selectbox("Chat with", contacts,
                                format_func=lambda x: f"{x['display_name']} (@{x['username']})",
                                key="direct_message_contact",
                                on_change=lambda: st.session_state.pop("direct_message_notice", None))
        st.markdown(f"### {selected['display_name']}  ·  @{selected['username']}")
        messages = load_direct_messages(me.id, selected["id"])
        visible_messages = []
        for row in messages:
            # Older secure-key messages were saved as a pair of encrypted envelopes.
            # Ignore the sender's self-copy so it is not shown twice in this normal chat.
            if row["sender_id"] == me.id and row["recipient_id"] == me.id:
                continue
            try:
                stored = json.loads(row["envelope"])
            except (TypeError, json.JSONDecodeError):
                stored = {}
            text = stored.get("text") if isinstance(stored, dict) else None
            if text is None:
                text = "This older message used the previous secure-key format and can’t be displayed here."
            visible_messages.append((row, text))
        if visible_messages:
            for row, text in visible_messages:
                role = "user" if row["sender_id"] == me.id else "assistant"
                with st.chat_message(role):
                    st.caption("You" if row["sender_id"] == me.id else row["sender_name"])
                    st.text(text)
                    st.caption(row["created_at"].replace("T", " ").replace("+00:00", " UTC"))
        else:
            st.caption(f"Start a private conversation with {selected['display_name']}.")
        prompt = st.chat_input(f"Message @{selected['username']}", max_chars=2000,
                               key=f"message_input_{selected['id']}")
        if prompt:
            try:
                send_direct_message(me.id, selected["id"], prompt)
                st.rerun(scope="fragment")
            except ValueError as exc:
                st.error(str(exc))


def main() -> None:
    st.set_page_config(page_title="IntraSocial", layout="centered", initial_sidebar_state="expanded")
    st.markdown("""<style>
html, body, [class*="css"] { font-family: system-ui, sans-serif; }
@media (max-width: 700px) { .block-container { padding: 1rem 1rem 3rem; } }
div[data-testid="stFormSubmitButton"] button { border-radius: 10px; }
</style>""", unsafe_allow_html=True)
    init_db()
    clear_auth = st.session_state.pop("auth_token_to_clear", False)
    bridge = auth_bridge(clear=clear_auth,
                         setToken=st.session_state.get("auth_token"), key="auth_bridge")
    if not clear_auth and "user" not in st.session_state and bridge and bridge.get("token"):
        user = user_from_session(bridge["token"])
        if user:
            st.session_state.user = user.__dict__
            st.session_state.auth_token = bridge["token"]
        else:
            st.session_state.auth_token_to_clear = True
            st.rerun()
    if "user" in st.session_state:
        app_view()
    else:
        auth_view()


if __name__ == "__main__":
    main()

