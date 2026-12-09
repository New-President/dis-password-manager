# DIS Password Manager

A **Flask password manager** that runs on [Vercel](https://vercel.com) without a database or server-side data writes. Flask renders the pages from Jinja templates; JavaScript handles accounts, encryption, vault changes and backups in the visitor's browser.

Each visitor's account and saved passwords are kept in **their own browser** (`localStorage`). Saved passwords are encrypted. Account names, service names and service usernames remain readable in local storage. Credentials are never uploaded to the host.

Features:

- User registration and login (accounts are per browser/device).
- Adding, generating, searching, viewing, editing and removing passwords.
- Checking password strength and checking for breached passwords with [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords). Only the first 5 characters of the password's SHA-1 hash leave the device.
- Portable, encrypted JSON backups and plain-text JSON import/export.
- Master passwords expire after 4 weeks and must then be changed.
- Changing the master password and deleting the account.

## Project Structure

| Path | Purpose |
| --- | --- |
| `main.py` | Active Flask app and Vercel WSGI entrypoint (`app`). |
| `requirements.txt` | Python runtime dependencies. |
| `.python-version` | Python 3.12 for Vercel deployments. |
| `templates/*.html` | Jinja pages rendered by Flask: home, login, register, dashboard, upload, profile, logout, 404. |
| `public/` | JavaScript, CSS and favicon; served by Vercel's CDN and by Flask locally. |
| `public/js/vault.js` | Core logic: storage, encryption, accounts, vault operations, import/export, HIBP check. |
| `public/js/ui.js` | Shared page helpers: auth guards, flash messages, navigation bar, downloads. |
| `public/js/pages/*.js` | Script for each page. |
| `public/css/common.css` | Shared styles (base layout and navigation bar). |
| `vercel.json` | Flask framework configuration, clean URLs and security headers (CSP). |
| `scripts/dev-server.mjs` | Optional Node launcher for the Flask app; automatically uses `.venv`. |
| `tests/` | Python Flask hosting checks plus Node tests for storage, crypto and recovery. |
| `e2e/` | Playwright desktop/mobile tests for the complete user flows and multiple tabs. |
| `legacy/` | The old file-backed implementation and its data, kept for reference and excluded from deployment. |

## How data is stored and protected

- Each account has a random 256-bit AES-GCM **data key**. Every saved password is encrypted with it separately.
- The data key is itself encrypted ("wrapped") with a key derived from the master password using **PBKDF2-SHA256 (600,000 iterations, random salt)**. The master password is never stored, not even as a hash. A wrong password simply fails to unwrap the key.
- When you log in, the unwrapped data key is kept in `sessionStorage` for that browser tab's session. **Logout** clears it along with generated passwords. Browsers may restore tab sessions, so use Logout when finished on a shared device.
- Changing the master password only re-wraps the data key, so earlier encrypted backups can still be imported.
- Password changes and account deletion invalidate sessions open in other tabs. Web Locks coordinate writes between tabs; a storage snapshot check also rejects stale writes.
- The site is served with a strict Content-Security-Policy (`script-src 'self'`, no inline scripts) to reduce XSS risk.
- Flask serves GET/HEAD requests for pages and assets. It creates no server sessions, accepts no credential uploads, and never imports the old file-backed managers. Account login and upload forms are handled in the browser.

> Because data lives only in the browser, clearing site data or switching browser, device or domain gives you an empty local account list. Private browsing may discard data when the session ends. Use **Download** regularly, then **Upload** to restore the encrypted backup. There is no automatic sync or password recovery.

### Back up and restore

**Download** saves a portable encrypted backup containing an encrypted vault, the wrapped data key and its key-derivation parameters. Service names, service usernames and passwords are all encrypted in this backup.

To restore after clearing browser data or on another device:

1. Register and log in to a local account on the destination. Its username and master password can be different.
2. Open **Upload**, choose the backup, and enter the master password that was active **when that backup was downloaded**.
3. Submit. Entries are decrypted locally and encrypted with the destination account's data key. Matching service names are replaced; other entries are kept.

Old backups still use their original backup-time master password after a password change. **Download (plain text)** saves a readable, portable file; anyone who has that file can read its contents.

### Legacy entry import/export

The JSON format is the same as the original app's `<user>_passwords.json`:

```json
{
  "github": ["my-username", "my-password"],
  "gmail": ["me@example.com", "v1:Base64EncryptedValue..."]
}
```

**Upload** also accepts this older entry-only format, up to 5 MB. Plain-text passwords are encrypted on import. Older `v1:...` entry exports need their original account and data key still present in the browser; they cannot recover lost browser storage. Values from another account or the old Flask server's Fernet key are skipped and listed. Export plain text from the old Flask app before migrating those entries.

## Deploying to Vercel

1. Push this repository to GitHub, GitLab or Bitbucket.
2. In Vercel, click **Add New → Project** and import the repository.
3. Keep the repository root as the **Root Directory**. `vercel.json` selects framework **Flask**. Vercel loads `app` from `main.py`, installs `requirements.txt`, and serves `public/` assets through its CDN. Keep the install, build and output settings at their framework defaults; remove any old `public` output-directory or empty install-command overrides from an existing project.
4. Click **Deploy**.

Or use the CLI:

```sh
npm i -g vercel
vercel        # preview deployment
vercel --prod # production deployment
```

No environment variables or databases are needed. The setup follows [Vercel's Flask deployment guide](https://vercel.com/docs/frameworks/backend/flask), with a supported Python version selected in `.python-version`. Keep a stable production domain: each preview URL or custom domain has separate browser storage.

## Running locally

Web Crypto needs HTTPS or `localhost`. Create a Python virtual environment, install Flask, and start the app. Python 3.12 is recommended to match the deployment runtime.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -B main.py  # http://localhost:3000
```

On macOS/Linux, use `.venv/bin/python` instead of `.venv\Scripts\python.exe`. Pass a port as the first argument, e.g. `main.py 8080`, or set `PORT`.

If you use the optional Node tooling (Node 22 or newer), `npm run dev` also starts this Flask app and automatically chooses the Python executable in `.venv`. Set `PYTHON` to override the executable. The local launcher uses Flask's development server; Vercel loads the WSGI application directly.

## Tests

```sh
npm test
```

This runs the vault tests and Flask tests. Run them separately with `npm run test:vault` and `npm run test:flask`, or run Flask's checks without Node:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -p 'test_*.py' -v
```

For the desktop/mobile browser tests:

```sh
npm ci
npx playwright install chromium
npm run test:e2e
```

Install the Python requirements first. You can set `PLAYWRIGHT_CHROMIUM_EXECUTABLE` to an existing Chrome/Chromium executable instead. The tests start and stop the actual Flask app. The optional breach API is mocked in browser tests; its request/response logic is covered by unit tests.

## Usage

1. **Register** a new account on the Register page. Usernames must be alphanumeric with at most 20 characters. Master passwords need at least 8 characters, including upper and lower case letters, a number and a special character.
2. **Log in**. On the **Dashboard** you can:
   - **Add Passwords** to store credentials.
   - **Generate Passwords** to create strong random passwords.
   - **View Passwords** to see a password with its strength and breach check, and change its service name, username or password.
   - **Remove Passwords** to delete credentials.
   - **Search Passwords** by service name.
   - **Download** a backup.
3. Use **Upload** to import a JSON file. Use **Profile** to change your master password or delete your account.

## Contributing

If you find a problem or want to contribute, please open an issue or contact the project maintainers.

Enjoy using DIS Password Manager!
