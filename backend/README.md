# Emirates Airways PTFS backend

This is a backend starter for the private staff portal. It is **not live on GitHub Pages**. GitHub Pages serves static files and cannot run Node.js APIs.

## Included
- Password-only staff sign-in; the password determines the role.
- Server-side scrypt password hash checks with timing-safe comparison.
- HttpOnly session cookie, session expiry, basic login rate limiting and no password logging.
- API routes: POST /api/login, GET /api/me, POST /api/logout, GET /api/health.

## Required before launch
1. Deploy this folder to a Node.js hosting service that supports environment secrets.
2. Set NODE_ENV=production.
3. Set ALLOWED_ORIGIN to the exact published website origin.
4. For each staff member, run node backend/hash-password.js on a trusted local computer and enter their private password. Combine the resulting salt:hash values in the host secret STAFF_PASSWORD_HASHES as JSON keyed by role, for example {"chief executive officer":"salt:hash","founder":"salt:hash","staff":"salt:hash","vchm":"salt:hash","hr":"salt:hash"}.
5. The staff page is preconfigured for https://emirates-ptfs-operations-api.onrender.com. If Render assigns a different hostname, update the EMIRATES_API_BASE fallback in staff-login.html to the exact Render URL.
6. Test each role and sign-out before sharing access.

Never add actual passwords, password hashes, or environment secrets to GitHub or public HTML/JavaScript. The current simple role-label passwords should be replaced with private, unique passwords before real deployment. The server has no preconfigured credentials and rejects all logins until hashes are supplied.

Render free web services may sleep when idle, so the first sign-in after inactivity can take a short while. This starter uses in-memory sessions and rate limits; restarting the service signs everyone out. For larger production use, add a shared session store, account recovery, audit logs and administration.
