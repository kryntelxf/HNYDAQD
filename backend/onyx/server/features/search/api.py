from fastapi import APIRouter, Depends, Header
from sqlalchemy.orm import Session

from onyx.auth.users import current_user
from onyx.chat.models import ChatSessionCreationResponse
from onyx.configs.constants import DEFAULT_PERSONA_ID
from onyx.context.search.preprocessing.access_filters import build_access_filters_for_user
from onyx.db.engine.sql_engine import get_session
from onyx.db.models import User
from onyx.db.persona import get_persona_by_id
from onyx.db.search_settings import get_current_search_settings
from onyx.natural_language_processing.search_nlp_models import EmbeddingModel
from onyx.secondary_llm_flows.query_expansion import (
    keyword_query_expansion,
    semantic_query_rephrase,
)
from onyx.server.features.search.models import (
    RawSearchRequest,
    SearchRequest,
    SearchResponse,
    SearchResult,
)
from onyx.server.features.search.utils import (
    _convert_sections_to_search_results,
    get_retrieval_filters,
    resolve_search_persona,
)
from onyx.server.query_and_chat.chat_backend import (
    handle_stream_message_objects,
    translate_message_to_chat_response,
)
from onyx.tools.tool_implementations.search.search_tool import SearchTool
from onyx.utils.logger import setup_logger
from shared_configs.configs import (
    DOC_EMBEDDING_CONTEXT_SIZE,
    MODEL_SERVER_HOST,
    MODEL_SERVER_PORT,
)
from shared_configs.contextvars import get_current_tenant_id

from hnydaqd.policy.onyx_gate import CLIENT_HEADER

logger = setup_logger()

router = APIRouter(prefix="/search")


@router.post("/search")
def search(
    request: SearchRequest,
    user: User | None = Depends(current_user),
    db_session: Session = Depends(get_session),
    hnydaqd_client: str | None = Header(default=None, alias=CLIENT_HEADER),
) -> SearchResponse:
    """Semantic search over the user's connected knowledge.

    This is the search endpoint used by the Search UI and by code that
    wants the full search pipeline (query expansion, LLM rerank,
    document selection). The results are the same objects that the
    chat agent's search tool would see.

    Query parameters:
      - query: required natural-language query
      - sources: optional list of DocumentSource values to scope
      - document_sets: optional list of document set names to scope
      - time_cutoff: optional ISO 8601 timestamp (documents updated after)
      - skip_query_expansion: when true, do not invoke the LLM for
        semantic rephrasing / keyword extraction
      - persona_id: optional persona to scope with
    """
    persona_id = request.persona_id or DEFAULT_PERSONA_ID
    persona, persona_search_info = resolve_search_persona(db_session, persona_id)

    user_selected_filters = get_retrieval_filters(request.sources, request.document_sets)
    if request.time_cutoff is not None:
        if user_selected_filters is None:
            user_selected_filters = BaseFilters()
        user_selected_filters = user_selected_filters.model_copy(
            update={
                "time_cutoff": request.time_cutoff,
                "time_filter_field": request.time_filter_field,
            }
        )

    if user_selected_filters is not None and user_selected_filters.document_set:
        require_document_set_access(
            db_session=db_session,
            document_set_names=user_selected_filters.document_set,
            user=user,
        )

    search_settings = get_current_search_settings(db_session)
    embedding_model = EmbeddingModel.from_db_model(
        search_settings=search_settings,
        server_host=MODEL_SERVER_HOST,
        server_port=MODEL_SERVER_PORT,
    )

    # Use search tool to ensure we're always aligned with search settings
    search_tool = SearchTool(
        tool_id=-1,
        user=user,
        persona_search_info=persona_search_info,
        llm=get_default_llm(),
        document_index=get_default_document_index(search_settings, None),
        user_selected_filters=user_selected_filters,
        project_id_filter=None,
        persona_id_filter=persona_id,
        slack_context=None,
        enable_slack_search=True,
        auto_detect_filters=request.auto_detect_filters,
        include_link=True,
        retrieval_only=False,
        hnydaqd_client=hnydaqd_client,
    )

    search_result = search_tool.search(
        llm_queries=[request.query],
        original_query=request.query,
        message_history=[],
        context=ToolContext(
            user_memory_context=None,
            user_info=user_info(db_session, user),
            inject_memories_in_prompt=False,
            skip_search_query_expansion=request.skip_query_expansion,
            search_context=SearchContext(),
        ),
        citation_start=0,
    )

    return SearchResponse(
        results=search_tool.parse_llm_response(search_result.content),
        docs=search_result.details.search_docs,
        final_context=search_tool.format_for_final_context(search_result),
        error_msg=search_result.content if not search_result.details else None,
    )


@router.post("/raw")
def raw_search(
    request: RawSearchRequest,
    user: User | None = Depends(current_user),
    db_session: Session = Depends(get_session),
    hnydaqd_client: str | None = Header(default=None, alias=CLIENT_HEADER),
) -> SearchResponse:
    """Retrieval-only search: no LLM query expansion, no rerank.

    This is the lower-level search endpoint that returns the raw sections
    from the retrieval pipeline. It is faster and cheaper but less precise.
    The ``context_chunks`` parameter controls how many neighboring chunks
    to include around each retrieved chunk.
    """
    user_selected_filters = get_retrieval_filters(request.sources, request.document_sets)
    if request.time_cutoff is not None:
        if user_selected_filters is None:
            user_selected_filters = BaseFilters()
        user_selected_filters = user_selected_filters.model_copy(
            update={
                "time_cutoff": request.time_cutoff,
                "time_filter_field": request.time_filter_field,
            }
        )

    if user_selected_filters is not None and user_selected_filters.document_set:
        require_document_set_access(
            db_session=db_session,
            document_set_names=user_selected_filters.document_set,
            user=user,
        )

    persona, persona_search_info = resolve_search_persona(
        db_session, request.persona_id or DEFAULT_PERSONA_ID
    )

    search_settings = get_current_search_settings(db_session)
    embedding_model = EmbeddingModel.from_db_model(
        search_settings=search_settings,
        server_host=MODEL_SERVER_HOST,
        server_port=MODEL_SERVER_PORT,
    )

    search_tool = SearchTool(
        tool_id=-1,
        user=user,
        persona_search_info=persona_search_info,
        llm=get_default_llm(),
        document_index=get_default_document_index(search_settings, None),
        user_selected_filters=user_selected_filters,
        project_id_filter=None,
        persona_id_filter=request.persona_id,
        slack_context=None,
        enable_slack_search=True,
        auto_detect_filters=False,
        include_link=True,
        retrieval_only=True,
        retrieval_context_chunks=request.context_chunks,
        hnydaqd_client=hnydaqd_client,
    )

    search_result = search_tool.search(
        llm_queries=[request.query],
        original_query=request.query,
        message_history=[],
        context=ToolContext(
            user_memory_context=None,
            user_info=user_info(db_session, user),
            inject_memories_in_prompt=False,
            skip_search_query_expansion=True,
            search_context=SearchContext(),
        ),
        citation_start=0,
    )

    return SearchResponse(
        results=search_tool.parse_llm_response(search_result.content),
        docs=search_result.details.search_docs,
        final_context=search_tool.format_for_final_context(search_result),
        error_msg=search_result.content if not search_result.details else None,
    )
