# VulnScope Verification Service

This is a standalone account and subscription service. Deploy this directory by itself; the VulnScope scanner does not need to be installed on the verification host.

## Deploy

1. Copy only the `verification_service` directory to a Python 3.12+ host with persistent storage and HTTPS/reverse-proxy support. The host must allow a continuously running Python web process.
2. From the directory containing `verification_service`, create and activate a virtual environment, then install its dependencies:

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   python -m pip install -r verification_service/requirements.txt
   ```

   On Windows, activate with `.venv\\Scripts\\activate`.

3. Generate an Ed25519 key pair from the directory above `verification_service`:

   ```bash
   python -m verification_service.keys
   ```

   Keep `VERIFICATION_PRIVATE_KEY` secret on the service host. Copy only `VERIFICATION_PUBLIC_KEY` to VulnScope clients.

4. Create `verification_service/.env` from `.env.example`. Set unique admin credentials, a random admin-session secret of at least 32 characters, the generated private key, the public hostname in `VERIFICATION_ALLOWED_HOSTS`, and a persistent database path. Do not commit this file.

5. Run behind an HTTPS reverse proxy. From the directory containing `verification_service`, start one worker:

   ```bash
   uvicorn verification_service.app:app --host 127.0.0.1 --port 8100 --workers 1
   ```

6. Open `https://your-host/admin/login` and sign in with `VERIFICATION_ADMIN_USERNAME` and `VERIFICATION_ADMIN_PASSWORD`. Create each subscriber, set the expiry date, and assign authorized domains or IP ranges.

The API health check is `GET /healthz`. Local VulnScope instances use `POST /api/v1/login`, `POST /api/v1/entitlement`, and `POST /api/v1/logout` over HTTPS. Login access tokens last 24 hours; signed entitlements expire after 60 seconds and include only the account's approved targets.

## Configure VulnScope

In each local VulnScope installation, set:

```ini
VERIFICATION_URL=https://your-host
VERIFICATION_PUBLIC_KEY=the_public_key_generated_above
VERIFICATION_ADMIN_URL=https://your-host/admin
SESSION_SECRET=a_unique_random_secret_for_this_local_installation
SESSION_COOKIE_SECURE=false
```

Keep `SESSION_COOKIE_SECURE=false` for the local loopback UI served over HTTP. Set it to `true` only when the VulnScope browser UI itself is served over HTTPS. The private signing key must never be copied into a VulnScope installation.

## Operational notes

- Back up the persistent verification database. Losing it loses subscriber accounts and active login tokens.
- Keep the private signing key backed up securely. Rotating it requires updating the public key in every VulnScope installation.
- If the verifier is unavailable, VulnScope fails closed and cannot refresh a subscription entitlement.
- A determined user who controls their local machine can modify their local VulnScope code. This service is suitable for subscription checks and controlled distribution, not tamper-proof licensing or DRM.
- Free hosts may sleep, use ephemeral disks, or prohibit long-running services. Confirm the plan supports persistence and continuous API access before relying on it.