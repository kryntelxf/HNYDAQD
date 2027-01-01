#!/usr/bin/env python3
"""Offline emergency recovery for one HNYDAQD restricted permission.

Run only by an operator on a trusted host, and only after every active holder of the
permission is lost. The recovery secret is read from the terminal (hidden input) or from
standard input. It is never read from argv, environment variables, or files, so it does
not reach shell history or process listings. Read hnydaqd/EMERGENCY_RECOVERY.md first.
"""

import argparse
import getpass
import sys
import uuid

from onyx.db.engine.sql_engine import SqlEngine, get_session_with_tenant
from onyx.db.enums import Permission
from onyx.db.hnydaqd_connector_trust import emergency_restore_holder__no_commit
from onyx.error_handling.exceptions import OnyxError

_RESTRICTED = sorted(
    permission.value
    for permission in Permission
    if permission.value.startswith("hnydaqd.")
)


def _read_secret() -> str:
    if sys.stdin.isatty():
        return getpass.getpass("HNYDAQD recovery secret (hidden): ").strip()
    return sys.stdin.readline().strip()


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--target-user-id", required=True, type=uuid.UUID)
    parser.add_argument("--permission", required=True, choices=_RESTRICTED)
    parser.add_argument("--reason", required=True)
    parser.add_argument("--operator-label", required=True)
    args = parser.parse_args()

    permission = Permission(args.permission)
    secret = _read_secret()
    SqlEngine.init_engine(pool_size=2, max_overflow=0)
    try:
        with get_session_with_tenant(tenant_id=args.tenant_id) as session:
            record = emergency_restore_holder__no_commit(
                session,
                recovery_secret=secret,
                target_user_id=args.target_user_id,
                permission=permission,
                reason=args.reason,
                operator_label=args.operator_label,
            )
            session.commit()
        print(
            f"restored: assignment_id={record.id} permission={permission.value} "
            f"tenant={args.tenant_id}"
        )
        return 0
    except OnyxError as exc:
        print(f"refused: {exc.error_code.name}", file=sys.stderr)
        return 1
    finally:
        secret = ""
        SqlEngine.reset_engine()


if __name__ == "__main__":
    sys.exit(main())
