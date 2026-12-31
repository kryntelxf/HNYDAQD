# HNYDAQD emergency recovery (runbook)

Status: DRAFT. Not approved for production. Approval needs PostgreSQL test evidence,
the dual-control procedure below, and the owner's sign-off.

## When to use it

Use this only when every active holder of a restricted permission is lost. That means
no `hnydaqd_permission_assignment` row with `revoked_at IS NULL` exists for the
permission. Ordinary assignment and revocation never reach this state. The last holder
cannot be revoked.

## Secret

- Generate the secret with 256 random bits. Do not choose it by hand. Do not use a
  human password.
  `python3 -c "import secrets; print(secrets.token_hex(32))"`
  Copy the output straight into the password manager. Do not paste it into a shell
  variable or a file.
- The secret is 64 lowercase hex characters. The server rejects any other shape.
- Compute the verifier. Enter the secret at the hidden prompt.
  `python3 -c "import getpass,hashlib; print(hashlib.sha256(getpass.getpass().strip().encode()).hexdigest())"`
- Store the verifier in `HNYDAQD_EMERGENCY_RECOVERY_SHA256` through the secret store of the
  API and worker hosts. Do not put it in a shell profile. The verifier is not the
  secret, but it still governs access, so restrict who can read or change it.
- The secret must never appear in logs, audit detail, error messages, command arguments,
  or shell history. The code enforces this for audit and errors. The operator must
  enforce it for the terminal and the password manager.

## Rotation

1. Generate a new secret and compute its verifier as above.
2. Replace `HNYDAQD_EMERGENCY_RECOVERY_SHA256` in the secret store.
3. Restart every API and worker instance. Until every instance restarts, the old verifier
   can still match on some instances.
4. Destroy the old secret from the password manager.
5. Record the rotation in the operations log, with the time and the operator label.

Rotate immediately after every use of recovery. A successful recovery does not
invalidate the secret.

## Procedure

1. Confirm that no holder exists. Use a read-only query, for example:
   `SELECT permission, count(*) FROM hnydaqd_permission_assignment WHERE revoked_at IS NULL GROUP BY permission;`
   Run it against the tenant schema. If a holder exists for the permission, stop. Use
   ordinary assignment instead.
2. Obtain approval from a second operator, recorded in the incident ticket. The code does
   not enforce dual control. The procedure does.
3. On the operator host, run:
   `python3 scripts/hnydaqd_emergency_recovery.py --tenant-id <tenant> --target-user-id <uuid> --permission <permission> --reason "<ticket>" --operator-label "<operator>"`
   Enter the secret at the hidden prompt, or pipe it from the password manager. Do not
   pass it as an argument.
4. Check the output. `restored:` means one holder row was created. `refused:` means the
   code path denied it. Look for the audit row with operation
   `permission_assignment.emergency_restore`, actor_kind `offline_recovery`, and
   `granted_via='offline_recovery'`.
5. Rotate the secret (see Rotation).

## What the code guarantees, and what it does not

Guaranteed by code, after the PostgreSQL tests pass:
- Recovery needs a well-formed secret and a well-formed configured verifier. Otherwise
  it refuses and audits the refusal.
- Recovery refuses if any holder exists. The guard-row lock serializes concurrent
  attempts, so only one succeeds.
- Each refusal is audited in a separate transaction. The audit detail holds no secret.

Not guaranteed by code:
- Dual control. This is procedure only.
- That only the right operators can read the verifier or the secret. This is an
  infrastructure control.
- Protection against a compromised operator host that captures the secret while it is
  typed.
