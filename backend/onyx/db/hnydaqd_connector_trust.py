"""HNYDAQD connector trust, destination authorization, and restricted permissions (DB).

Sensitive permissions are read only from hnydaqd_permission_assignment. Group grants,
User.effective_permissions, the admin override, and User.is_superuser never satisfy
them. This module does not read User.is_superuser.

Invariants:
- An ordinary revoke never removes the last active holder of a restricted permission.
  Each permission has a guard row, hnydaqd_permission_guard. Every path that can
  remove or add a holder locks that row first and holds the lock until commit. Those
  paths are this service, the row trigger for direct SQL, and emergency recovery.
  Database triggers reject identity changes, DELETE and UPDATE that leave no holder,
  and TRUNCATE of the assignment table.
- Emergency recovery runs only when no holder exists. It needs a recovery secret whose
  SHA-256 is set in HNYDAQD_EMERGENCY_RECOVERY_SHA256 on the operator host. No HTTP route
  imports this module.
- Refused security-sensitive operations are audited in their own transaction, so the
  audit row survives the caller's rollback.

Functions ending in __no_commit flush but do not commit. The caller commits.
"""

import datetime
import hashlib
import hmac
import logging
import os
import re
from uuid import UUID

from hnydaqd.config import ClassificationLevel
from hnydaqd.policy.connector_trust import (
    RESTRICTED_PERMISSION_VALUES,
    DestinationGrant,
    DestinationPurpose,
    DestinationRequest,
    ceiling_for,
    destination_permits,
    effective_document_level,
    is_within,
    parse_level,
)
from hnydaqd.policy.tool_destination import (
    CREDENTIAL_LEVEL,
    MAX_ENDPOINT_LENGTH,
    MAX_PROVIDER_LENGTH,
    MCP_PROVIDER,
    OAUTH_CREDENTIAL_LEVEL,
    OAUTH_PROVIDER,
    TOOL_PROVIDER_CLEARANCE,
    ToolDestination,
    make_tool_destination,
    oauth_endpoint_identity,
)
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from onyx.db.engine.sql_engine import get_session_with_tenant
from onyx.db.enums import Permission
from onyx.db.models import (
    Connector,
    ConnectorCredentialPair,
    HnydaqdConnectorTrust,
    HnydaqdDestinationAuthorization,
    HnydaqdPermissionAssignment,
    HnydaqdPermissionGuard,
    HnydaqdTrustAudit,
    User,
)
from onyx.error_handling.error_codes import OnyxErrorCode
from onyx.error_handling.exceptions import OnyxError
from shared_configs.contextvars import get_current_tenant_id

logger = logging.getLogger(__name__)

EMERGENCY_RECOVERY_SHA256_ENV = "HNYDAQD_EMERGENCY_RECOVERY_SHA256"
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_MAX_PROVIDER_LENGTH = MAX_PROVIDER_LENGTH
_MAX_ENDPOINT_LENGTH = MAX_ENDPOINT_LENGTH
_ASSIGNMENT_TABLE = "hnydaqd_permission_assignment"
_TRUST_TABLE = "hnydaqd_connector_trust"
_DESTINATION_TABLE = "hnydaqd_destination_authorization"


def _lock_holders(db_session: Session, permission: Permission) -> None:
    """Lock the guard row of one permission until commit.

    ORM access, so the tenant schema_translate_map applies. The row trigger in the
    migration takes the same row lock for direct SQL, in the same order.
    """
    db_session.execute(
        pg_insert(HnydaqdPermissionGuard)
        .values(permission=permission.value)
        .on_conflict_do_nothing(index_elements=["permission"])
    )
    db_session.execute(
        select(HnydaqdPermissionGuard.permission)
        .where(HnydaqdPermissionGuard.permission == permission.value)
        .with_for_update()
    )


def _active_assignment(
    db_session: Session, user_id: UUID, permission: Permission, *, lock: bool = False
) -> HnydaqdPermissionAssignment | None:
    statement = select(HnydaqdPermissionAssignment).where(
        HnydaqdPermissionAssignment.user_id == user_id,
        HnydaqdPermissionAssignment.permission == permission.value,
        HnydaqdPermissionAssignment.revoked_at.is_(None),
    )
    if lock:
        statement = statement.with_for_update()
    return db_session.scalar(statement)


def _record_rejection(
    db_session: Session,
    *,
    actor_id: UUID | None,
    actor_kind: str,
    operation: str,
    target_table: str,
    target_id: str,
    detail: dict[str, object],
) -> None:
    """Persist a refusal in its own transaction, on the current tenant's schema.

    get_session_with_tenant applies the tenant's schema_translate_map and shard. The
    audit session is not taken from db_session's bind, so a pooled connection cannot
    carry another tenant's search_path into it. If the audit write fails, the caller
    gets INTERNAL_ERROR, and no audit row is claimed. The exception message is not
    logged, because it could contain sensitive data.
    """
    del db_session  # The audit write never uses the caller's session.
    _record_audit_event(
        actor_id=actor_id,
        actor_kind=actor_kind,
        operation=operation,
        target_table=target_table,
        target_id=target_id,
        detail=detail,
    )


def record_destination_rejection(
    *, actor_id: UUID | None, operation: str, detail: dict[str, object]
) -> None:
    """Audit a refused destination-authorization API call in its own transaction.

    A failed write raises INTERNAL_ERROR, so the refusal stays fail closed.
    """
    _record_audit_event(
        actor_id=actor_id,
        actor_kind="user" if actor_id is not None else "anonymous",
        operation=operation,
        target_table=_DESTINATION_TABLE,
        target_id="destination_authorization",
        detail=detail,
    )


def _record_audit_event(
    *,
    actor_id: UUID | None,
    actor_kind: str,
    operation: str,
    target_table: str,
    target_id: str,
    detail: dict[str, object],
) -> None:
    """Persist one audit event in its own transaction on the current tenant schema.

    Used for refusals and for successful permission checks. A failed write raises
    INTERNAL_ERROR, so the protected operation does not run without its audit row.
    """
    tenant_id = get_current_tenant_id()
    try:
        with get_session_with_tenant(tenant_id=tenant_id) as audit_session:
            _append_audit__no_commit(
                audit_session,
                actor_id=actor_id,
                actor_kind=actor_kind,
                operation=operation,
                target_table=target_table,
                target_id=target_id,
                detail=detail,
            )
            audit_session.commit()
    except Exception as exc:
        logger.error(
            "HNYDAQD audit write failed: operation=%s tenant=%s error=%s",
            operation,
            tenant_id,
            type(exc).__name__,
        )
        raise OnyxError(
            OnyxErrorCode.INTERNAL_ERROR,
            "Audit write failed; the operation was refused.",
        ) from exc


def record_permission_check_allowed(
    *, actor_id: UUID, permission: Permission, operation: str
) -> None:
    """Audit a successful restricted permission check before the operation runs."""
    _record_audit_event(
        actor_id=actor_id,
        actor_kind="user",
        operation="permission_check.allowed",
        target_table=_ASSIGNMENT_TABLE,
        target_id=str(actor_id),
        detail={"permission": permission.value, "operation": operation},
    )


def require_restricted_permission(
    db_session: Session, actor: User | None, permission: Permission
) -> UUID:
    """Return the actor id when an active assignment exists for this permission.

    Group grants and the admin override do not count. A missing or inactive actor
    fails closed. Each denial is audited.
    """
    if permission.value not in RESTRICTED_PERMISSION_VALUES:
        raise OnyxError(
            OnyxErrorCode.INTERNAL_ERROR, "Permission is not a restricted permission."
        )
    if actor is None or not actor.is_active:
        _record_rejection(
            db_session,
            actor_id=actor.id if actor is not None else None,
            actor_kind="user" if actor is not None else "anonymous",
            operation="permission_check.denied",
            target_table=_ASSIGNMENT_TABLE,
            target_id=permission.value,
            detail={"permission": permission.value, "reason": "unauthenticated"},
        )
        raise OnyxError(
            OnyxErrorCode.UNAUTHENTICATED, "An active authenticated actor is required."
        )
    if _active_assignment(db_session, actor.id, permission) is None:
        _record_rejection(
            db_session,
            actor_id=actor.id,
            actor_kind="user",
            operation="permission_check.denied",
            target_table=_ASSIGNMENT_TABLE,
            target_id=str(actor.id),
            detail={"permission": permission.value, "reason": "no_active_assignment"},
        )
        raise OnyxError(
            OnyxErrorCode.INSUFFICIENT_PERMISSIONS,
            f"Missing permission {permission.value}.",
        )
    return actor.id


def _require_locked(
    db_session: Session, actor: User | None, permission: Permission
) -> UUID:
    """Lock the permission guard, then check the actor, in one transaction.

    Mutations call this first. A revocation of the same permission takes the same
    guard lock. The two operations therefore run in one order: the mutation commits
    before the revocation, or the revocation commits first and the check fails.
    Locks are taken in a fixed order: manage guard first, then any target guard.
    """
    _lock_holders(db_session, permission)
    return require_restricted_permission(db_session, actor, permission)


def assign_restricted_permission__no_commit(
    db_session: Session,
    *,
    actor: User | None,
    target_user_id: UUID,
    permission: Permission,
    reason: str,
) -> HnydaqdPermissionAssignment:
    """Assign a restricted permission. Only an active holder of the manage permission may assign.

    Self-assignment is refused and audited. Emergency recovery is a separate
    procedure (emergency_restore_holder__no_commit).
    """
    actor_id = _require_locked(
        db_session, actor, Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE
    )
    stated_reason = _validated_reason(reason)
    if actor_id == target_user_id:
        _record_rejection(
            db_session,
            actor_id=actor_id,
            actor_kind="user",
            operation="permission_assignment.refused_self",
            target_table=_ASSIGNMENT_TABLE,
            target_id=str(target_user_id),
            detail={"permission": permission.value},
        )
        raise OnyxError(
            OnyxErrorCode.INSUFFICIENT_PERMISSIONS, "Self-assignment is not allowed."
        )
    target = db_session.get(User, target_user_id)
    if target is None or not target.is_active:
        raise OnyxError(OnyxErrorCode.NOT_FOUND, "Target user not found.")
    return _insert_assignment__no_commit(
        db_session,
        actor_id=actor_id,
        target_user_id=target_user_id,
        permission=permission,
        reason=stated_reason,
        operation="permission_assignment.assign",
    )


def emergency_restore_holder__no_commit(
    db_session: Session,
    *,
    recovery_secret: str,
    target_user_id: UUID,
    permission: Permission,
    reason: str,
    operator_label: str,
) -> HnydaqdPermissionAssignment:
    """Restore the first holder after every holder of a restricted permission is lost.

    Offline operator procedure, not an API route. See hnydaqd/EMERGENCY_RECOVERY.md.

    - The secret must be 64 lowercase hex characters, which is 256 random bits.
    - HNYDAQD_EMERGENCY_RECOVERY_SHA256 must hold the SHA-256 of that hex string.
      Any other configuration fails closed.
    - The comparison uses hmac.compare_digest. The secret is never logged or audited.
      The audit detail carries only the verifier's first 12 characters.
    - The guard lock serializes concurrent attempts. Refusals are audited.
    """
    if permission.value not in RESTRICTED_PERMISSION_VALUES:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Not a restricted permission.")
    stated_reason = _validated_reason(reason)
    label = operator_label.strip()
    if not label or len(label) > 128:
        raise OnyxError(
            OnyxErrorCode.BAD_REQUEST, "A short operator label is required."
        )
    configured = os.environ.get(EMERGENCY_RECOVERY_SHA256_ENV, "").strip().lower()
    verifier_well_formed = _SHA256_HEX.fullmatch(configured) is not None
    secret_well_formed = _SHA256_HEX.fullmatch(recovery_secret) is not None
    matches = False
    if verifier_well_formed and secret_well_formed:
        presented = hashlib.sha256(recovery_secret.encode()).hexdigest()
        matches = hmac.compare_digest(presented, configured)
    if not matches:
        _record_rejection(
            db_session,
            actor_id=None,
            actor_kind="anonymous",
            operation="permission_assignment.refused_recovery_secret",
            target_table=_ASSIGNMENT_TABLE,
            target_id=str(target_user_id),
            detail={
                "permission": permission.value,
                "operator_label": label,
                "verifier_well_formed": verifier_well_formed,
                "secret_well_formed": secret_well_formed,
                "verifier_id": configured[:12] if verifier_well_formed else None,
            },
        )
        raise OnyxError(
            OnyxErrorCode.INSUFFICIENT_PERMISSIONS,
            "Emergency recovery is not authorized.",
        )
    target = db_session.get(User, target_user_id)
    if target is None or not target.is_active:
        raise OnyxError(OnyxErrorCode.NOT_FOUND, "Target user not found.")
    _lock_holders(db_session, permission)
    holder_exists = db_session.scalar(
        select(HnydaqdPermissionAssignment.id).where(
            HnydaqdPermissionAssignment.permission == permission.value,
            HnydaqdPermissionAssignment.revoked_at.is_(None),
        )
    )
    if holder_exists is not None:
        _record_rejection(
            db_session,
            actor_id=None,
            actor_kind="offline_recovery",
            operation="permission_assignment.refused_holder_exists",
            target_table=_ASSIGNMENT_TABLE,
            target_id=str(target_user_id),
            detail={"permission": permission.value, "operator_label": label},
        )
        raise OnyxError(
            OnyxErrorCode.CONFLICT,
            "An active holder exists. Emergency recovery is refused.",
        )
    return _insert_assignment__no_commit(
        db_session,
        actor_id=None,
        target_user_id=target_user_id,
        permission=permission,
        reason=stated_reason,
        operation="permission_assignment.emergency_restore",
        extra_detail={"operator_label": label, "verifier_id": configured[:12]},
    )


def _insert_assignment__no_commit(
    db_session: Session,
    *,
    actor_id: UUID | None,
    target_user_id: UUID,
    permission: Permission,
    reason: str,
    operation: str,
    extra_detail: dict[str, object] | None = None,
) -> HnydaqdPermissionAssignment:
    """Insert one holder row under the guard lock. actor_id None means offline recovery."""
    _lock_holders(db_session, permission)
    if (
        _active_assignment(db_session, target_user_id, permission, lock=True)
        is not None
    ):
        raise OnyxError(OnyxErrorCode.CONFLICT, "Target already holds this permission.")
    record = HnydaqdPermissionAssignment(
        user_id=target_user_id,
        permission=permission.value,
        reason=reason,
        granted_by=actor_id,
        granted_via="user" if actor_id is not None else "offline_recovery",
    )
    db_session.add(record)
    db_session.flush()
    _append_audit__no_commit(
        db_session,
        actor_id=actor_id,
        actor_kind="user" if actor_id is not None else "offline_recovery",
        operation=operation,
        target_table=_ASSIGNMENT_TABLE,
        target_id=str(record.id),
        detail={
            "target_user_id": str(target_user_id),
            "permission": permission.value,
            "reason": reason,
            **(extra_detail or {}),
        },
    )
    return record


def revoke_restricted_permission__no_commit(
    db_session: Session,
    *,
    actor: User | None,
    target_user_id: UUID,
    permission: Permission,
    reason: str,
) -> int:
    """Revoke one holder. The last active holder of a permission is never removed.

    The holder set is locked and read with FOR UPDATE. The database trigger repeats
    the check, so a direct UPDATE that bypasses this function still fails.
    """
    actor_id = _require_locked(
        db_session, actor, Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE
    )
    stated_reason = _validated_reason(reason)
    _lock_holders(db_session, permission)
    holders = list(
        db_session.scalars(
            select(HnydaqdPermissionAssignment)
            .where(
                HnydaqdPermissionAssignment.permission == permission.value,
                HnydaqdPermissionAssignment.revoked_at.is_(None),
            )
            .order_by(HnydaqdPermissionAssignment.id)
            .with_for_update()
        ).all()
    )
    target_row = next((row for row in holders if row.user_id == target_user_id), None)
    if target_row is None:
        raise OnyxError(OnyxErrorCode.NOT_FOUND, "No active assignment to revoke.")
    if len(holders) <= 1:
        _record_rejection(
            db_session,
            actor_id=actor_id,
            actor_kind="user",
            operation="permission_assignment.refused_last_holder",
            target_table=_ASSIGNMENT_TABLE,
            target_id=str(target_row.id),
            detail={
                "permission": permission.value,
                "target_user_id": str(target_user_id),
                "self_revoke": actor_id == target_user_id,
            },
        )
        raise OnyxError(
            OnyxErrorCode.CONFLICT,
            "The last active holder cannot be revoked. Use emergency recovery only "
            "after every holder is lost.",
        )
    target_row.revoked_at = func.now()
    target_row.revoked_by = actor_id
    db_session.flush()
    _append_audit__no_commit(
        db_session,
        actor_id=actor_id,
        actor_kind="user",
        operation="permission_assignment.revoke",
        target_table=_ASSIGNMENT_TABLE,
        target_id=str(target_row.id),
        detail={
            "target_user_id": str(target_user_id),
            "permission": permission.value,
            "reason": stated_reason,
        },
    )
    return target_row.id


def _append_audit__no_commit(
    db_session: Session,
    *,
    actor_id: UUID | None,
    actor_kind: str,
    operation: str,
    target_table: str,
    target_id: str,
    detail: dict[str, object],
) -> None:
    db_session.add(
        HnydaqdTrustAudit(
            actor_user_id=actor_id,
            actor_kind=actor_kind,
            operation=operation,
            target_table=target_table,
            target_id=target_id,
            detail=detail,
        )
    )
    db_session.flush()


def _validated_reason(reason: str) -> str:
    stripped = reason.strip()
    if not stripped:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "A reason is required.")
    return stripped


def _validated_level(raw: str) -> str:
    level = parse_level(raw)
    if level is None:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Unknown classification level.")
    return level.value


def get_active_connector_trust(
    db_session: Session, *, actor: User | None, cc_pair_id: int
) -> HnydaqdConnectorTrust | None:
    require_restricted_permission(
        db_session, actor, Permission.HNYDAQD_CONNECTOR_TRUST_READ
    )
    return db_session.scalar(
        select(HnydaqdConnectorTrust).where(
            HnydaqdConnectorTrust.cc_pair_id == cc_pair_id,
            HnydaqdConnectorTrust.revoked_at.is_(None),
        )
    )


def set_connector_trust__no_commit(
    db_session: Session,
    *,
    actor: User | None,
    cc_pair_id: int,
    max_level: str,
    reason: str,
) -> HnydaqdConnectorTrust:
    """Set connector trust. Missing ceiling or a level above it is refused and audited."""
    actor_id = _require_locked(
        db_session, actor, Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE
    )
    level = _validated_level(max_level)
    stated_reason = _validated_reason(reason)
    pair = _connector_pair(db_session, cc_pair_id)
    if pair is None:
        raise OnyxError(OnyxErrorCode.NOT_FOUND, "Connector pair not found.")
    connector = db_session.get(Connector, pair.connector_id)
    if connector is None:
        raise OnyxError(OnyxErrorCode.NOT_FOUND, "Connector not found.")
    source_type = connector.source.value
    ceiling = ceiling_for(source_type)
    if ceiling is None:
        _record_rejection(
            db_session,
            actor_id=actor_id,
            actor_kind="user",
            operation="connector_trust.refused_no_ceiling",
            target_table=_TRUST_TABLE,
            target_id=str(cc_pair_id),
            detail={"source_type": source_type, "requested_level": level},
        )
        raise OnyxError(
            OnyxErrorCode.CONFLICT,
            f"No server trust ceiling is configured for source {source_type}.",
        )
    if not is_within(level, ceiling):
        _record_rejection(
            db_session,
            actor_id=actor_id,
            actor_kind="user",
            operation="connector_trust.refused_above_ceiling",
            target_table=_TRUST_TABLE,
            target_id=str(cc_pair_id),
            detail={
                "source_type": source_type,
                "requested_level": level,
                "ceiling": ceiling.value,
            },
        )
        raise OnyxError(
            OnyxErrorCode.BAD_REQUEST,
            "Requested level is above the server ceiling for this source.",
        )
    previous = _revoke_active_connector_trust__no_commit(
        db_session, actor_id=actor_id, cc_pair_id=cc_pair_id, reason=stated_reason
    )
    record = HnydaqdConnectorTrust(
        cc_pair_id=cc_pair_id,
        source_type=source_type,
        max_level=level,
        reason=stated_reason,
        created_by=actor_id,
    )
    db_session.add(record)
    db_session.flush()
    _append_audit__no_commit(
        db_session,
        actor_id=actor_id,
        actor_kind="user",
        operation="connector_trust.set",
        target_table=_TRUST_TABLE,
        target_id=str(record.id),
        detail={
            "cc_pair_id": cc_pair_id,
            "source_type": source_type,
            "max_level": level,
            "reason": stated_reason,
            "previous_id": previous,
        },
    )
    return record


def _connector_pair(
    db_session: Session, cc_pair_id: int
) -> ConnectorCredentialPair | None:
    """Look up a pair by its id. The primary key is (connector_id, credential_id)."""
    return db_session.scalar(
        select(ConnectorCredentialPair).where(ConnectorCredentialPair.id == cc_pair_id)
    )


def effective_connector_level(
    db_session: Session,
    *,
    cc_pair_id: int,
    document_level: object,
) -> ClassificationLevel:
    """Indexing-side resolution for one document of one connector pair.

    Trust never promotes a document. A missing trust record, a missing connector, or
    a missing ceiling resolves to RAW_SECRET. An active trust record above the current
    ceiling is a policy violation. It is audited and resolves to RAW_SECRET.
    """
    pair = _connector_pair(db_session, cc_pair_id)
    connector = None if pair is None else db_session.get(Connector, pair.connector_id)
    trust = db_session.scalar(
        select(HnydaqdConnectorTrust).where(
            HnydaqdConnectorTrust.cc_pair_id == cc_pair_id,
            HnydaqdConnectorTrust.revoked_at.is_(None),
        )
    )
    if trust is None or connector is None:
        return effective_document_level(
            document_level=document_level,
            trust_level=None,
            ceiling_level=None,
            trust_active=False,
            source_type_matches=False,
        )
    source_type = connector.source.value
    ceiling = ceiling_for(source_type)
    if ceiling is not None and not is_within(trust.max_level, ceiling):
        _record_rejection(
            db_session,
            actor_id=None,
            actor_kind="system",
            operation="connector_trust.policy_violation",
            target_table=_TRUST_TABLE,
            target_id=str(trust.id),
            detail={
                "cc_pair_id": cc_pair_id,
                "source_type": source_type,
                "trust_level": trust.max_level,
                "ceiling": ceiling.value,
            },
        )
    return effective_document_level(
        document_level=document_level,
        trust_level=trust.max_level,
        ceiling_level=ceiling,
        trust_active=True,
        source_type_matches=trust.source_type == source_type,
    )


def revoke_connector_trust__no_commit(
    db_session: Session,
    *,
    actor: User | None,
    cc_pair_id: int,
    reason: str,
) -> int | None:
    actor_id = _require_locked(
        db_session, actor, Permission.HNYDAQD_CONNECTOR_TRUST_MANAGE
    )
    return _revoke_active_connector_trust__no_commit(
        db_session,
        actor_id=actor_id,
        cc_pair_id=cc_pair_id,
        reason=_validated_reason(reason),
    )


def _revoke_active_connector_trust__no_commit(
    db_session: Session,
    *,
    actor_id: UUID,
    cc_pair_id: int,
    reason: str,
) -> int | None:
    active = db_session.scalar(
        select(HnydaqdConnectorTrust)
        .where(
            HnydaqdConnectorTrust.cc_pair_id == cc_pair_id,
            HnydaqdConnectorTrust.revoked_at.is_(None),
        )
        .with_for_update()
    )
    if active is None:
        return None
    active.revoked_at = func.now()
    active.revoked_by = actor_id
    db_session.flush()
    _append_audit__no_commit(
        db_session,
        actor_id=actor_id,
        actor_kind="user",
        operation="connector_trust.revoke",
        target_table=_TRUST_TABLE,
        target_id=str(active.id),
        detail={"cc_pair_id": cc_pair_id, "reason": reason},
    )
    return active.id


def _grant_target(
    provider: str, endpoint: str, purpose: DestinationPurpose
) -> tuple[str, str]:
    """Return the provider and endpoint identity a grant must store.

    OAuth grants store the endpoint without query or fragment, the same identity the
    runtime check uses. Their provider is fixed. A credential grant names the MCP
    provider. A request that does not match the identity is refused.
    """
    if purpose == DestinationPurpose.OAUTH:
        identity = oauth_endpoint_identity(endpoint)
        if identity is None or provider != OAUTH_PROVIDER:
            raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Invalid OAuth endpoint.")
        return provider, identity
    if purpose == DestinationPurpose.CREDENTIAL and provider != MCP_PROVIDER:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Invalid credential provider.")
    return provider, endpoint


def set_destination_authorization__no_commit(
    db_session: Session,
    *,
    actor: User | None,
    provider: str,
    endpoint: str,
    purpose: DestinationPurpose,
    max_level: str,
    reason: str,
    expires_at: datetime.datetime,
) -> HnydaqdDestinationAuthorization:
    actor_id = _require_locked(
        db_session, actor, Permission.HNYDAQD_DESTINATION_AUTH_MANAGE
    )
    tenant_id = get_current_tenant_id()
    clean_provider = provider.strip()
    clean_endpoint = endpoint.strip()
    if not clean_provider or len(clean_provider) > _MAX_PROVIDER_LENGTH:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Invalid provider.")
    if not clean_endpoint or len(clean_endpoint) > _MAX_ENDPOINT_LENGTH:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Invalid endpoint.")
    clean_provider, clean_endpoint = _grant_target(
        clean_provider, clean_endpoint, purpose
    )
    level = _validated_level(max_level)
    stated_reason = _validated_reason(reason)
    _validate_expiry(db_session, expires_at)
    _revoke_active_destination__no_commit(
        db_session,
        actor_id=actor_id,
        tenant_id=tenant_id,
        provider=clean_provider,
        endpoint=clean_endpoint,
        purpose=purpose,
        reason=stated_reason,
    )
    record = HnydaqdDestinationAuthorization(
        tenant_id=tenant_id,
        provider=clean_provider,
        endpoint=clean_endpoint,
        purpose=purpose.value,
        max_level=level,
        reason=stated_reason,
        created_by=actor_id,
        expires_at=expires_at,
    )
    db_session.add(record)
    db_session.flush()
    _append_audit__no_commit(
        db_session,
        actor_id=actor_id,
        actor_kind="user",
        operation="destination_authorization.set",
        target_table=_DESTINATION_TABLE,
        target_id=str(record.id),
        detail={
            "tenant_id": tenant_id,
            "provider": clean_provider,
            "endpoint": clean_endpoint,
            "purpose": purpose.value,
            "max_level": level,
            "reason": stated_reason,
            "expires_at": expires_at.isoformat(),
        },
    )
    return record


_MAX_GRANT_LIFETIME = datetime.timedelta(days=366)


def _validate_expiry(db_session: Session, expires_at: datetime.datetime) -> None:
    """Require a timezone-aware expiry in the future, within a fixed lifetime.

    The database clock is the reference, so application clock skew cannot pass
    a stale expiry.
    """
    if expires_at.tzinfo is None:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Expiry must include a timezone.")
    db_now = db_session.scalar(select(func.now()))
    if db_now is None:
        raise OnyxError(OnyxErrorCode.INTERNAL_ERROR, "Database clock unavailable.")
    if expires_at <= db_now:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Expiry must be in the future.")
    if expires_at - db_now > _MAX_GRANT_LIFETIME:
        raise OnyxError(OnyxErrorCode.BAD_REQUEST, "Expiry is too far in the future.")


def revoke_destination_authorization__no_commit(
    db_session: Session,
    *,
    actor: User | None,
    provider: str,
    endpoint: str,
    purpose: DestinationPurpose,
    reason: str,
) -> int | None:
    actor_id = _require_locked(
        db_session, actor, Permission.HNYDAQD_DESTINATION_AUTH_MANAGE
    )
    clean_provider, clean_endpoint = _grant_target(
        provider.strip(), endpoint.strip(), purpose
    )
    return _revoke_active_destination__no_commit(
        db_session,
        actor_id=actor_id,
        tenant_id=get_current_tenant_id(),
        provider=clean_provider,
        endpoint=clean_endpoint,
        purpose=purpose,
        reason=_validated_reason(reason),
    )


def _revoke_active_destination__no_commit(
    db_session: Session,
    *,
    actor_id: UUID,
    tenant_id: str,
    provider: str,
    endpoint: str,
    purpose: DestinationPurpose,
    reason: str,
) -> int | None:
    active = db_session.scalar(
        select(HnydaqdDestinationAuthorization)
        .where(
            HnydaqdDestinationAuthorization.tenant_id == tenant_id,
            HnydaqdDestinationAuthorization.provider == provider,
            HnydaqdDestinationAuthorization.endpoint == endpoint,
            HnydaqdDestinationAuthorization.purpose == purpose.value,
            HnydaqdDestinationAuthorization.revoked_at.is_(None),
        )
        .with_for_update()
    )
    if active is None:
        return None
    active.revoked_at = func.now()
    active.revoked_by = actor_id
    db_session.flush()
    _append_audit__no_commit(
        db_session,
        actor_id=actor_id,
        actor_kind="user",
        operation="destination_authorization.revoke",
        target_table=_DESTINATION_TABLE,
        target_id=str(active.id),
        detail={
            "tenant_id": tenant_id,
            "provider": provider,
            "endpoint": endpoint,
            "purpose": purpose.value,
            "reason": reason,
        },
    )
    return active.id


def is_destination_permitted(
    db_session: Session,
    *,
    level: str,
    request: DestinationRequest,
    provider_clearance: str,
) -> bool:
    """Runtime check: clearance and an active destination authorization must pass.

    The request tenant must match the current tenant. A mismatch denies and is audited.
    """
    current_tenant = get_current_tenant_id()
    if request.tenant_id != current_tenant:
        _record_rejection(
            db_session,
            actor_id=None,
            actor_kind="system",
            operation="destination_authorization.refused_tenant_mismatch",
            target_table=_DESTINATION_TABLE,
            target_id=request.provider[:64],
            detail={
                "request_tenant": request.tenant_id,
                "current_tenant": current_tenant,
                "provider": request.provider,
            },
        )
        return False
    row = db_session.scalar(
        select(HnydaqdDestinationAuthorization).where(
            HnydaqdDestinationAuthorization.tenant_id == request.tenant_id,
            HnydaqdDestinationAuthorization.provider == request.provider,
            HnydaqdDestinationAuthorization.endpoint == request.endpoint,
            HnydaqdDestinationAuthorization.purpose == request.purpose.value,
            HnydaqdDestinationAuthorization.revoked_at.is_(None),
        )
    )
    grant = (
        None
        if row is None
        else DestinationGrant(
            tenant_id=row.tenant_id,
            provider=row.provider,
            endpoint=row.endpoint,
            purpose=DestinationPurpose(row.purpose),
            max_level=row.max_level,
            active=row.revoked_at is None,
            expires_at=row.expires_at,
        )
    )
    # Database clock decides expiry, so application clock skew cannot extend a grant.
    now = db_session.scalar(select(func.now()))
    if now is None:
        return False
    return destination_permits(
        level,
        request=request,
        grant=grant,
        provider_clearance=provider_clearance,
        now=now,
    )


def check_tool_destination(
    db_session: Session,
    *,
    level: str,
    destination: ToolDestination | None,
    tool_label: str,
) -> bool:
    """Return True only with an active TOOL grant for this destination and level.

    Each decision is audited in its own transaction, accepted or refused. A missing
    destination is refused. An audit failure raises, and the caller denies the tool.
    """
    tenant_id = get_current_tenant_id()
    if destination is None:
        _record_audit_event(
            actor_id=None,
            actor_kind="system",
            operation="tool_destination.refused_no_identity",
            target_table=_DESTINATION_TABLE,
            target_id=tool_label[:64],
            detail={
                "tenant_id": tenant_id,
                "tool": tool_label,
                "level": level,
                "purpose": DestinationPurpose.TOOL.value,
            },
        )
        return False
    allowed = is_destination_permitted(
        db_session,
        level=level,
        request=DestinationRequest(
            tenant_id=tenant_id,
            provider=destination.provider,
            endpoint=destination.endpoint,
            purpose=DestinationPurpose.TOOL,
        ),
        provider_clearance=TOOL_PROVIDER_CLEARANCE.value,
    )
    _record_audit_event(
        actor_id=None,
        actor_kind="system",
        operation=(
            "tool_destination.accepted" if allowed else "tool_destination.refused"
        ),
        target_table=_DESTINATION_TABLE,
        target_id=destination.provider[:64],
        detail={
            "tenant_id": tenant_id,
            "tool": tool_label,
            "provider": destination.provider,
            "endpoint_sha256": hashlib.sha256(
                destination.endpoint.encode("utf-8")
            ).hexdigest(),
            "level": level,
            "purpose": DestinationPurpose.TOOL.value,
        },
    )
    return allowed


def check_oauth_destination(db_session: Session, *, endpoint_url: str) -> bool:
    """Return True only with an active OAUTH grant for this endpoint at RAW_SECRET.

    Credentials travel to OAuth endpoints, so a TOOL grant never covers them.
    The grant's own max level is the clearance. Each decision is audited in its
    own transaction. An audit failure raises, and the caller denies the request.
    """
    tenant_id = get_current_tenant_id()
    identity = oauth_endpoint_identity(endpoint_url)
    destination = make_tool_destination(OAUTH_PROVIDER, identity) if identity else None
    level = OAUTH_CREDENTIAL_LEVEL.value
    if destination is None:
        _record_audit_event(
            actor_id=None,
            actor_kind="system",
            operation="oauth_destination.refused_no_identity",
            target_table=_DESTINATION_TABLE,
            target_id=OAUTH_PROVIDER,
            detail={
                "tenant_id": tenant_id,
                "level": level,
                "purpose": DestinationPurpose.OAUTH.value,
            },
        )
        return False
    allowed = is_destination_permitted(
        db_session,
        level=level,
        request=DestinationRequest(
            tenant_id=tenant_id,
            provider=destination.provider,
            endpoint=destination.endpoint,
            purpose=DestinationPurpose.OAUTH,
        ),
        provider_clearance=OAUTH_CREDENTIAL_LEVEL.value,
    )
    _record_audit_event(
        actor_id=None,
        actor_kind="system",
        operation=(
            "oauth_destination.accepted" if allowed else "oauth_destination.refused"
        ),
        target_table=_DESTINATION_TABLE,
        target_id=destination.provider[:64],
        detail={
            "tenant_id": tenant_id,
            "provider": destination.provider,
            "endpoint_sha256": hashlib.sha256(
                destination.endpoint.encode("utf-8")
            ).hexdigest(),
            "level": level,
            "purpose": DestinationPurpose.OAUTH.value,
        },
    )
    return allowed


def check_credential_destination(
    db_session: Session, *, server_url: str | None, tool_label: str
) -> bool:
    """Return True only with an active CREDENTIAL grant for this MCP server at RAW_SECRET.

    Credentials are never covered by a TOOL or OAUTH grant. The grant's own max
    level is the clearance. Each decision is audited in its own transaction. An
    audit failure raises, and the caller denies the transmission.
    """
    tenant_id = get_current_tenant_id()
    destination = make_tool_destination(MCP_PROVIDER, server_url)
    level = CREDENTIAL_LEVEL.value
    if destination is None:
        _record_audit_event(
            actor_id=None,
            actor_kind="system",
            operation="credential_destination.refused_no_identity",
            target_table=_DESTINATION_TABLE,
            target_id=tool_label[:64],
            detail={
                "tenant_id": tenant_id,
                "tool": tool_label,
                "level": level,
                "purpose": DestinationPurpose.CREDENTIAL.value,
            },
        )
        return False
    allowed = is_destination_permitted(
        db_session,
        level=level,
        request=DestinationRequest(
            tenant_id=tenant_id,
            provider=destination.provider,
            endpoint=destination.endpoint,
            purpose=DestinationPurpose.CREDENTIAL,
        ),
        provider_clearance=CREDENTIAL_LEVEL.value,
    )
    _record_audit_event(
        actor_id=None,
        actor_kind="system",
        operation=(
            "credential_destination.accepted"
            if allowed
            else "credential_destination.refused"
        ),
        target_table=_DESTINATION_TABLE,
        target_id=destination.provider[:64],
        detail={
            "tenant_id": tenant_id,
            "tool": tool_label,
            "provider": destination.provider,
            "endpoint_sha256": hashlib.sha256(
                destination.endpoint.encode("utf-8")
            ).hexdigest(),
            "level": level,
            "purpose": DestinationPurpose.CREDENTIAL.value,
        },
    )
    return allowed
