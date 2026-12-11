# ... (bagian import dan kode sebelumnya tetap sama persis) ...

def handle_send_chat_message(
    chat_message_req: SendMessageRequest,
    request: Request,
    user: User = Depends(
        require_permission(Permission.WRITE_CHAT, allow_anonymous=True)
    ),
    _rate_limit_check: None = Depends(check_token_rate_limits),
    _api_key_usage_check: None = Depends(check_api_key_usage),
) -> StreamingResponse | ChatFullResponse:
    """
    This endpoint is used to send a new chat message.
    ...
    """
    logger.debug(
        "Received new chat message for session %s", chat_message_req.chat_session_id
    )

    # HNYDAQD: the resolved role is recorded for telemetry only. Enforcement
    # happens per tool invocation (SearchTool, open_url, file checks), not here.
    hny_user_role = resolve_hnydaqd_role(user)
    logger.debug(
        "HNYDAQD: telemetry role for user=%s role=%s (enforcement is per tool)",
        user.id,
        hny_user_role.value,
    )

    # Check before streaming starts, so the client gets a status, not a packet.
    # Only the session's owner learns that it waits; the turn reports any
    # other caller's access error.
    if chat_message_req.chat_session_id is not None:
        with get_session_with_current_tenant() as db_session:
            try:
                get_chat_session_by_id(
                    chat_session_id=chat_message_req.chat_session_id,
                    user_id=user.id,
                    db_session=db_session,
                )
            except ValueError:
                pass
            else:
                _reject_while_approval_waits(
                    db_session, chat_message_req.chat_session_id
                )

# ... (sisa file tetap sama persis) ...
