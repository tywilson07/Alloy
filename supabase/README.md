# Alloy backend

- `migrations/20260905000000_baseline.sql`: the database as it was before the security change. For local testing only; it already exists on the live project.
- `migrations/20261228180000_secure_auth_and_rls.sql`: Supabase Auth logins plus row level security.
- `migrations/20261228200000_invites.sql`: one-use invite codes. Signup is refused without one.
- `functions/account`: login, signup (needs an invite), password reset, email/password changes. Deploy with `verify_jwt` off (it checks tokens itself).
- `functions/send-push`: message notifications. Also `verify_jwt` off, for the same reason.
- `tests/security.test.mjs`: attack tests, for a local stack only.

## Switching the live app over

1. Supabase dashboard → Authentication → turn off "Allow new users to sign up". Signups go through `account`, which still works.
2. Back up the live data.
3. Deploy `account` (new, so nothing uses it yet).
4. Together, since the old app and new database don't work with each other: run the security migration, deploy `send-push`, merge to `main`.
5. Everyone uses "Forgot password?" once to set a new password.
6. Delete the old `request-password-reset` function. Once settled: `drop table private.legacy_password_hashes;`

Change someone's role only from the Supabase dashboard (`users.role`).
