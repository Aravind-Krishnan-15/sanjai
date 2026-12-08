# IntraSocial

A small, self-hosted internal social network built with Streamlit and SQLite. It includes account registration and login, profiles, posts, comments, a chronological feed, likes, and one-to-one direct messages.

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

## Direct messages

Direct messages are stored by the app server and shown only in the conversation between the sender and recipient. No separate messaging key or passphrase is required. Message text is stored in the SQLite database, so anyone with direct access to that database can read it. Use HTTPS, restrict database access, and use managed persistent storage for a public deployment.

This is a functional single-server prototype, not a security-audited communications product. Secure and back up the database, rate-limit login, and use a managed database before relying on the service for real users.

## Included concepts

- `User`, `Post`, `Comment`, and `Message` domain models
- Decorators for login-required and input access control
- Generator-based paginated feed loading
- Async external integration health check example
- SQLite persistence with parameterized SQL and password hashing

