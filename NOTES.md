# Authentication security and rollout notes

## Findings and impact

| Severity | Finding | What can happen if it is left unresolved |
|---|---|---|
| High | SQL injection: the prior email lookup placed user input directly in SQL. | Crafted login or signup input could change a database query, expose account data, bypass checks, or modify data if the database role has those permissions. |
| High | Unsalted SHA-256 password hashes: this is a fast, general-purpose hash with no per-user salt. | Anyone who obtains the users table can test guesses very quickly and reuse recovered passwords against other services. Equal passwords also produce equal hashes. |
| Medium | Different login errors for unknown email and wrong password. | Attackers can enumerate registered accounts, then target those users with phishing or credential-stuffing attempts. |
| Medium | Email lookup and signup were case-sensitive and did not normalize input. | Case variants can create multiple records for one mailbox, cause inconsistent login/reset behavior, and undermine duplicate-account checks. |

## Changes in this module

- Email lookup uses a bound SQL parameter; never concatenate or interpolate authentication input into SQL.
- Signup and login trim and lowercase email addresses. Lookups use `LOWER(email)` so existing mixed-case records remain findable during rollout.
- New passwords use Node.js `scrypt` with a random per-password salt and a versioned hash string containing the algorithm parameters. The verifier accepts the supported 16,384 and 32,768 work factors so a cost increase can be rolled out without locking out hashes created by the previous setting.
- Existing 64-character SHA-256 hashes are verified only to support migration. A successful legacy login immediately replaces that hash with a scrypt hash. A failed legacy login still performs scrypt work.
- Unknown-user and incorrect-password failures use the same `AuthError` message. Unknown users and malformed email attempts perform dummy scrypt work to reduce timing differences.
- Signup maps the expected PostgreSQL unique-index violation to the duplicate-account error. The database index described below is required; the preliminary lookup alone cannot prevent concurrent duplicate signups.

## Required production database rollout

The application code cannot make email identity unique without a matching database constraint. The SQL below assumes PostgreSQL, as indicated by the `$1` parameter syntax in this module.

1. **Find collisions before changing data.** Review every result; do not merge accounts automatically.

   ```sql
   SELECT LOWER(BTRIM(email)) AS normalized_email, COUNT(*) AS account_count
   FROM users
   GROUP BY LOWER(BTRIM(email))
   HAVING COUNT(*) > 1;
   ```

2. **Resolve collisions and normalize existing rows.** Decide with the account/data owners which record is authoritative, and preserve a recovery path before changing or merging accounts. Then normalize remaining email values:

   ```sql
   UPDATE users SET email = LOWER(BTRIM(email));
   ```

3. **Create the unique index before deploying the application**, during an appropriate maintenance window. For a large production table, assess lock impact and use the database's online/concurrent index procedure if supported. The index name must match the one handled by the service:

   ```sql
   CREATE UNIQUE INDEX users_email_lower_unique ON users (LOWER(email));
   ```

   If index creation reports duplicates, stop and resolve them; do not bypass the constraint.

4. **Deploy and monitor.** Verify that duplicate signup attempts (including simultaneous requests) return the expected duplicate-account response, and monitor database errors, login failure rates, and scrypt CPU/latency.

5. **Plan legacy-hash retirement.** Existing SHA-256 hashes remain vulnerable while their owners have not logged in. Track how many legacy hashes remain, prompt or require password resets for dormant/high-risk accounts, and remove legacy verification after the migration window. Treat a database dump as a credential incident even though hashes are stored.

6. **Tune password-hashing cost using production-like hardware and concurrency.** The current scrypt parameters are a baseline, not a universal optimum. Before changing the work factor, add the new value to the verifier's explicit safe allowlist, confirm the memory ceiling supports it, test verification of old and new hashes, then deploy. Successful logins with a lower supported work factor are rehashed using the current setting. Do not accept arbitrary parameters from the stored hash. Consider a vetted Argon2id library if adding and maintaining a production dependency is acceptable.

## Operational protections outside this module

- Require TLS for all auth traffic; apply per-IP and per-account rate limits, progressive backoff, and monitoring to login and signup.
- Use a breached-password check and establish a password-length policy at signup. Do not silently truncate passwords.
- This service returns an authenticated user but does not create a session. The caller must issue and rotate a secure session (for example, an `HttpOnly`, `Secure`, appropriately `SameSite` cookie), protect state-changing requests against CSRF, and invalidate sessions on password reset.
- Keep database credentials least-privileged and ensure logs never include plaintext passwords, password hashes, or raw authentication payloads.

## Auth-flow tests to keep

Run `npm test` after changes. Tests should cover:

- valid signup, invalid email, missing password, and duplicate signup;
- normalized/case-variant email lookup and duplicate prevention;
- parallel signup attempts for the same normalized email (only one may succeed);
- parameterized lookup with SQL metacharacters in input;
- successful login, wrong password, unknown user, malformed email, and identical public failure messages for wrong/unknown credentials;
- salted, non-plaintext password hashes; same password for two accounts must produce different stored values;
- successful legacy SHA-256 login upgrading the stored hash, failed legacy verification not authenticating, and supported scrypt hashes continuing to verify during cost-factor rollouts;
- unexpected database errors propagating rather than being reported as successful authentication.
