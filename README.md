# IntraSocial

A small, self-hosted internal social network built with Streamlit and SQLite. It includes account registration and login, profiles, posts, comments, a chronological feed, and browser-encrypted direct messages.

## Streamlit Community Cloud

Deploy `app.py` as the main file after pushing this project to a **private GitHub repository**. Community Cloud's local filesystem is not durable storage: the SQLite database and uploaded media can be lost when the app restarts or redeploys. Use a managed database and object storage before relying on this for real users. Keep `api.py` as an optional local API; the Community Cloud app entry point is `app.py`.

## Run locally

Python 3.10 or newer is recommended.

```powershell
cd intrasocial
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

The SQLite database is created in this folder on first launch. Keep it and its backups private. Set `INTRASOCIAL_DB` to choose another database path.

An optional REST API is included. In a second terminal, run `uvicorn api:app --host 127.0.0.1 --port 8000`. Interactive API documentation is available at `http://127.0.0.1:8000/docs`. Set a long random `INTRASOCIAL_TOKEN_SECRET` before exposing the API beyond localhost.

## Direct message encryption

Messages use Web Crypto in the browser: P-256 ECDH, HKDF-SHA-256, and AES-GCM. Each message is encrypted separately for the sender and recipient. The app server stores encrypted private-key backups and message ciphertext; the private key backup is protected by a separate passphrase that is never sent to the server. Losing that passphrase means the encrypted history cannot be recovered. A new device can restore the key using the encrypted backup and passphrase.

This is a functional single-server prototype, not a security-audited communications product. For deployment, serve only over HTTPS, set strong Streamlit secrets and host controls, secure and back up the database, rate-limit login, and obtain an independent cryptographic review. Browser extensions, compromised devices, and account impersonation remain outside this prototype's protections. Public-key authenticity is currently tied to the authenticated account and database; there is no out-of-band fingerprint verification.

## Included concepts

- `User`, `Post`, `Comment`, and `Message` domain models
- Decorators for login-required and input access control
- Generator-based paginated feed loading
- Async external integration health check example
- SQLite persistence with parameterized SQL and password hashing
