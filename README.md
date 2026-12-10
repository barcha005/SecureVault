# SecureVault

SecureVault is a web application for storing files in a Neon PostgreSQL database. The Flask server validates and encrypts uploaded files before it saves their encrypted contents. Users can list their own files and download them after SecureVault verifies their integrity.

SecureVault uses hybrid encryption: AES-256-GCM encrypts file data, while RSA-OAEP protects each file's AES key. The user interface is built with Flask, Jinja templates, HTML, CSS, and vanilla JavaScript.

> **Encryption model:** Encryption and decryption happen on the Flask server, not in the browser. SecureVault protects stored file contents, but it is not a zero-knowledge or end-to-end encrypted service. The server needs `APP_MASTER_KEY` to recover user RSA private keys and decrypt files. PostgreSQL also stores file metadata such as filenames, MIME types, sizes, categories, and timestamps in readable form.

## Features

- User registration and login with Argon2id password hashes.
- RSA-3072 keypair created for each new user.
- AES-256-GCM encryption of file data in independently authenticated chunks.
- RSA-OAEP with SHA-256 and MGF1-SHA256 to wrap each file's AES key.
- Authenticated file manifest containing the original size, chunk count, and SHA-256 digest.
- File ownership checks for listing, metadata, and download operations.
- Upload validation for filename, extension, declared MIME type, file signature, and size.
- Transactional storage of encrypted chunks and document metadata.
- Integrity verification before a complete download is returned.
- CSRF protection, login and registration rate limits, secure cookie settings, and browser security headers.
- Responsive dashboard with real account and document data from the existing APIs.

## Technologies

| Area | Technology |
| --- | --- |
| Web server | Python, Flask |
| Pages | Jinja, HTML5, CSS3, vanilla JavaScript |
| Database | Neon PostgreSQL |
| Database access and migrations | SQLAlchemy, Flask-Migrate, Alembic, Psycopg |
| Password hashing | Argon2id (`argon2-cffi`) |
| Encryption | Python `cryptography` package |
| Forms and CSRF | Flask-WTF |
| Rate limiting | Flask-Limiter |
| Email validation | `email-validator` |
| Tests | Pytest |

## Hybrid encryption

SecureVault uses symmetric encryption for file contents and public-key encryption for the smaller file key.

1. The server generates one cryptographically random 256-bit AES key for a file.
2. The file is processed in chunks. Each chunk is encrypted separately with AES-256-GCM and a unique 12-byte nonce. Authenticated additional data binds each chunk to its user, document, position, total chunk count, and encryption version.
3. SecureVault calculates the original file's SHA-256 digest and puts it, the original size, and the chunk count in a manifest. The manifest is encrypted and authenticated with AES-GCM.
4. RSA-OAEP using SHA-256 and MGF1-SHA256 encrypts only the 32-byte AES key. RSA is not used to encrypt the file contents.
5. On download, the server recovers the user's RSA private key, unwraps the AES key, and verifies the manifest, chunk sequence, authentication tags, final file size, and SHA-256 digest. It returns the file only after all checks pass.

Each user RSA private key is itself encrypted with AES-256-GCM using the server-side `APP_MASTER_KEY`. Its nonce and encrypted value are stored in PostgreSQL. The public key is stored in the database in readable form. Neither the private key nor `APP_MASTER_KEY` is sent to frontend JavaScript.

## System architecture

```text
Browser (Jinja pages, CSS, vanilla JavaScript)
        │ HTTPS requests, CSRF token, authenticated session
        ▼
Flask application
  ├── Registration and login ── Argon2id + RSA key management
  ├── Upload API ── validation ── chunked AES-256-GCM encryption
  ├── Download API ── key unwrap ── verification ── temporary plaintext stream
  └── SQLAlchemy / Flask-Migrate
        │ TLS with certificate and hostname verification
        ▼
Neon PostgreSQL
```

The existing database schema contains these tables:

| Table | Purpose |
| --- | --- |
| `users` | Account details and password hashes |
| `user_crypto_keys` | Public key and encrypted private key material |
| `documents` | File metadata, wrapped AES key, and encrypted manifest |
| `encrypted_file_chunks` | Ciphertext, nonce, and authentication tag for each chunk |
| `encryption_logs` | Schema support for encryption-related records |

File contents, chunks, the manifest, and private key material are protected before they are stored. File names and other document metadata are not encrypted by this application.

## Requirements

- Python 3.10 or newer.
- A Neon PostgreSQL project and its connection string.
- A 32-byte `APP_MASTER_KEY` and a strong `SECRET_KEY`.
- Network access from the application host to Neon.

## Installation

### 1. Get the project and create a virtual environment

From the project directory, run one of the following.

**Windows PowerShell:**

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

**Linux or macOS:**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### 2. Configure environment variables

Copy the example environment file:

```powershell
Copy-Item .env.example .env
```

On Linux or macOS:

```bash
cp .env.example .env
```

Edit `.env` locally. Replace each placeholder with a value from your own environment. Do not commit `.env`, share it, or paste its contents into source control.

Generate a session secret and master key with Python:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

The first command creates a value for `SECRET_KEY`. The second creates a base64 value for `APP_MASTER_KEY`. SecureVault also accepts `APP_MASTER_KEY` as 64 hexadecimal characters. Keep a protected backup of the master key: losing it makes existing encrypted RSA private keys unrecoverable.

## Environment variables

| Variable | Purpose | Default or notes |
| --- | --- | --- |
| `DATABASE_URL` | Neon PostgreSQL connection string | Required for database operations. SecureVault normalizes the URL for Psycopg and enforces `sslmode=verify-full` using certifi's CA bundle. |
| `SECRET_KEY` | Signs Flask session cookies and CSRF tokens | Required. Use a unique random value with at least 32 characters. |
| `APP_MASTER_KEY` | Encrypts and decrypts user RSA private keys | Required. Must decode to exactly 32 bytes. |
| `FLASK_APP` | Flask CLI application | Example value: `app.py`. |
| `FLASK_DEBUG` | Enables local Flask debug mode | Keep `0` in production. Only use `1` for local development. |
| `SESSION_COOKIE_SECURE` | Requires HTTPS for the session cookie | Use `1` over HTTPS. Local HTTP development requires `FLASK_DEBUG=1` and `SESSION_COOKIE_SECURE=0`. |
| `MAX_CONTENT_LENGTH` | Maximum HTTP request body size | Defaults to 52,428,800 bytes (50 MiB). |
| `MAX_FILE_SIZE` | Maximum accepted file size | Defaults to the `MAX_CONTENT_LENGTH` value. |
| `CHUNK_SIZE` | File encryption and decryption chunk size | Defaults to 1,048,576 bytes (1 MiB). |
| `RATELIMIT_STORAGE_URI` | Flask-Limiter storage backend | Defaults to `memory://`. Configure shared storage for multi-worker deployments. |

The `.env.example` file contains placeholders only. Never put real database passwords or cryptographic keys in the README or frontend files.

## Neon PostgreSQL setup

1. Create a Neon project and database.
2. Copy its PostgreSQL connection string into `DATABASE_URL` in your local `.env`. Use the pooled connection string if it fits your deployment.
3. Keep the URL in the format supplied by Neon. SecureVault converts `postgres://` or `postgresql://` to the Psycopg SQLAlchemy driver format and overrides SSL parameters to use certificate and hostname verification.
4. Confirm the connection:

   ```powershell
   python -m flask --app app.py db-check
   ```

5. Apply the existing migrations:

   ```powershell
   python -m flask --app app.py db upgrade
   ```

The same commands work in Linux and macOS shells. Do not manually create duplicate tables. Flask-Migrate applies the schema already included in `migrations/`.

## Run the application

For a local HTTP-only development server, set these values in `.env`:

```dotenv
FLASK_DEBUG=1
SESSION_COOKIE_SECURE=0
```

Then start the app:

```powershell
python -m flask --app app.py run --host 127.0.0.1
```

Open `http://127.0.0.1:5000/`. The health endpoint is `http://127.0.0.1:5000/health`.

This debug setup is for local development only. For deployment, use HTTPS, set `FLASK_DEBUG=0`, set `SESSION_COOKIE_SECURE=1`, and configure the hosting proxy to redirect HTTP traffic to HTTPS.

## Deploy to Render

The repository includes `render.yaml`, which configures a Python web service, installs `requirements.txt`, starts the Flask application with Gunicorn, and checks `/health`. Render serves the application over HTTPS. The service uses one Gunicorn worker with four threads because the current login rate limiter stores counters in process memory; adding workers without shared rate-limit storage would split those counters. This configuration is a starting point and may need more capacity for larger workloads.

1. Push this repository to a Git provider supported by Render.
2. In Render, choose **New +** → **Blueprint** and connect the repository. Render reads `render.yaml` from the repository root. Alternatively, create a **Web Service** with the Python 3 runtime, build command `pip install -r requirements.txt`, start command `gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 4 --timeout 120 app:app`, and health check path `/health`.
3. In the service's Environment settings, set `DATABASE_URL` to the Neon PostgreSQL connection string. Keep it secret; the application validates its TLS certificate and hostname.
4. Set `APP_MASTER_KEY` to the exact key currently used by the database if it contains SecureVault accounts. Do not generate a replacement for an existing database: previously encrypted RSA private keys cannot be decrypted with a different master key. Keep the key in Render's secret environment settings and never commit or print it.
5. Render generates `SECRET_KEY` through the Blueprint configuration. Confirm `FLASK_DEBUG=0` and `SESSION_COOKIE_SECURE=1` are set. Keep the service's environment variables private.
6. Deploy the service. Check Render's deploy logs for build and Gunicorn startup errors, then open `/health`; a successful health response confirms the web process is answering, not that the database is reachable.
7. If this Neon database has not yet had the project's existing migrations applied, run `python -m flask --app app.py db upgrade` once from a trusted environment configured with the Render `DATABASE_URL` and the required application secrets, or use a Render pre-deploy command if your service plan supports it. This applies the existing migration history only; no new migration was added for deployment. Do not run test cleanup or database-reset commands against production.
8. To check PostgreSQL connectivity without displaying the connection string, run `python -m flask --app app.py db-check` in an environment with the same private variables configured. The `/health` endpoint does not perform a database check.

Required Render variables are `DATABASE_URL`, `APP_MASTER_KEY`, and `SECRET_KEY`; `render.yaml` marks database URL and master key as values to enter privately and generates a Flask session secret. The app also sets `FLASK_APP=app.py`, `FLASK_DEBUG=0`, and `SESSION_COOKIE_SECURE=1`. Optional `MAX_CONTENT_LENGTH`, `MAX_FILE_SIZE`, `CHUNK_SIZE`, and `RATELIMIT_STORAGE_URI` use the documented defaults unless you configure them. Configure shared rate-limit storage before increasing the Gunicorn worker count.

## Pages and API routes

| Route | Purpose |
| --- | --- |
| `/` | Public landing page |
| `/register` | Registration page and account endpoint |
| `/login` | Login page and sign-in endpoint |
| `/logout` | CSRF-protected sign-out (`POST`) |
| `/dashboard` | Authenticated dashboard |
| `/upload` | Authenticated upload page; also the legacy upload endpoint for `POST` |
| `/documents` | Authenticated file list |
| `/documents/<id>` | Authenticated document details page |
| `/security` | Security information page |
| `/profile` | Authenticated profile and sign-out form |
| `/account` | Authenticated account JSON endpoint |
| `POST /api/documents` | Authenticated, CSRF-protected file upload |
| `GET /api/documents` | List the current user's documents |
| `GET /api/documents/<id>` | Get metadata for an owned document |
| `GET /api/documents/<id>/download` | Verify and download an owned document |
| `/health` | Basic application health response |

The upload endpoint accepts multipart form data with a `file` field. The frontend sends CSRF tokens on state-changing requests. Document APIs only return records owned by the signed-in user.

## File support and storage behavior

Accepted extensions are:

- **Documents:** PDF, DOC, DOCX, TXT, RTF
- **Images:** JPG, JPEG, PNG, WEBP, GIF, BMP, TIFF
- **Video:** MP4, MOV, AVI, MKV, WEBM
- **Spreadsheets:** XLS, XLSX, CSV, ODS
- **Archives:** ZIP, 7Z

SecureVault checks the extension, declared MIME type, filename, file size, and a format signature. These checks do not prove that a file is safe to open. The application does not unpack archives, run a malware scanner, or perform full parser-based validation.

Encryption uses bounded chunks, but multipart upload handling may spool request data to the host's temporary storage. Large verified downloads also use a temporary spooled file before returning plaintext. Secure and restrict the host's temporary directory; disk encryption is recommended. SecureVault closes temporary download files after use.

## Security features

- Password hashes use Argon2id; plaintext passwords are not stored.
- RSA-3072 keypairs are generated for new users. The RSA private key is stored only as AES-GCM ciphertext and nonce.
- Each file uses one random 256-bit AES key. AES-GCM authenticates the file chunks and encrypted manifest.
- RSA-OAEP-SHA256 wraps only file AES keys.
- Chunk authentication data binds chunks to the user, document, index, total count, and encryption version.
- The server verifies every chunk, file size, and whole-file SHA-256 digest before it returns a download.
- The login route is limited to five requests per minute per client IP; registration submissions are limited to five per hour per client IP.
- State-changing routes require CSRF tokens. Session cookies use `HttpOnly`, `SameSite=Lax`, and secure-cookie settings.
- PostgreSQL connections use TLS with certificate and hostname verification.
- Responses include Content Security Policy and other browser security headers.
- File contents and cryptographic keys are not written to application logs by the application code.

The default rate-limit storage is process-local memory. It does not share counters between workers and does not persist across restarts. Configure a shared `RATELIMIT_STORAGE_URI` in a multi-worker deployment.

## Tests

Install the project dependencies, configure `DATABASE_URL`, `SECRET_KEY`, and `APP_MASTER_KEY`, then run:

```powershell
python -m pytest -q
```

The tests cover authentication, key management, AES-GCM, RSA-OAEP, chunk integrity, upload validation and rollback, ownership checks, downloads, CSRF, and frontend integration. PostgreSQL-backed tests create randomly named test users and test files, then clean up the generated test users. Run them against a dedicated development or test Neon database, not a production database.

## Limitations and operational notes

- Encryption is performed by the server. A server operator with access to both the database and `APP_MASTER_KEY` can recover user private keys and decrypt stored files. This is not zero-knowledge encryption.
- Filenames, extensions, MIME types, file sizes, categories, and timestamps are stored as readable document metadata.
- Losing `APP_MASTER_KEY` prevents decryption of stored user RSA private keys. Securely back it up and restrict who can access it.
- The application has no password reset or password change workflow, no public-key management interface, and no file preview route.
- The default Flask session is a signed client-side cookie. Logout clears the current browser's cookie; the app does not provide server-side session revocation for a copied cookie.
- Malware scanning and full file-format parsing are not included. Treat downloaded files according to your organization's file-handling policy.
- Production HTTPS termination, HTTP-to-HTTPS redirection, shared rate-limit storage, encrypted temporary storage, backups, monitoring, and secret-manager configuration must be provided and checked by the deployment operator.

## Project layout

```text
app.py                 Flask application setup and CLI commands
render.yaml            Render Python web service configuration
requirements.txt       Python application dependencies, including Gunicorn
auth.py                Authentication-protected route helper
config.py              Environment and database TLS configuration
models.py              SQLAlchemy database models
crypto/                AES-GCM, RSA-OAEP, and private-key protection
services/              Authentication, chunk encryption, upload, and download services
routes/                Authentication, account, document, and page routes
templates/             Jinja page templates
static/css/             Frontend styles
static/js/              Frontend behavior and API integration
migrations/             Flask-Migrate / Alembic schema migrations
tests/                  Automated tests
```
