# ... (bagian import dan kode sebelumnya tetap sama persis) ...

def _enforce_contextual_rag_policy(
    chunks_by_doc: list[DocAwareChunk], llm: LLM
) -> None:
    """HNYDAQD: refuse to send a document to a model its classification forbids.

    Called before any LLM call on document content in the contextual path. Raises
    ProviderRoutingError, so the document fails and is retried. It is never
    indexed silently without context, and never sent to a disallowed provider.
    Classification comes from trusted metadata only (unmanaged = RAW_SECRET).
    """
    from hnydaqd.policy.indexing import assert_contextual_rag_provider_allowed

    assert_contextual_rag_provider_allowed(
        [chunks_by_doc[0].source_document],
        llm.config.model_provider,
    )


def _summarize_document(doc_content: str, llm: LLM) -> str:
    """The LLM's summary of a document. A failed call raises so the document
    fails on its own after the per-document retry: Contextual Retrieval on
    never means documents silently indexed without it."""
    # The document changes on every call, so there is no prefix to cache.
    prompt_msg = UserMessage(
        content=DOCUMENT_SUMMARY_PROMPT.format(document=doc_content)
    )
    response = llm.invoke(
        GenerationRequest(
            messages=[prompt_msg],
            options=GenerationOptions(
                max_tokens=MAX_CONTEXT_TOKENS,
                reasoning_effort=CONTEXTUAL_RAG_REASONING_EFFORT,
            ),
        ),
        context=GenerationContext(
            flow=LLMFlow.CONTEXTUAL_RAG_DOC_SUMMARY,
            content_mode=TraceContentMode.METADATA_ONLY,
            total_timeout_s=CONTEXTUAL_RAG_LLM_TIMEOUT,
        ),
    )
    return response.text


def add_document_summaries(
    chunks_by_doc: list[DocAwareChunk],
    llm: LLM,
    tokenizer: BaseTokenizer,
    trunc_doc_tokens: int,
) -> list[int] | None:
    """
    Adds a document summary to a list of chunks from the same document.
    Returns the number of tokens in the document.
    """

    doc_tokens = []
    # this is value is the same for each chunk in the document; 0 indicates
    # There is not enough space for contextual RAG (the chunk content
    # and possibly metadata took up too much space)
    if chunks_by_doc[0].contextual_rag_reserved_tokens == 0:
        return None

    _enforce_contextual_rag_policy(chunks_by_doc, llm)

    doc_tokens = tokenizer.encode(chunks_by_doc[0].source_document.get_text_content())
    doc_content = tokenizer_trim_middle(doc_tokens, trunc_doc_tokens, tokenizer)
    doc_summary = _summarize_document(doc_content, llm)

    for chunk in chunks_by_doc:
        chunk.doc_summary = doc_summary

    return doc_tokens


def add_chunk_summaries(
    chunks_by_doc: list[DocAwareChunk],
    llm: LLM,
    tokenizer: BaseTokenizer,
    trunc_doc_chunk_tokens: int,
    doc_tokens: list[int] | None,
) -> None:
    """
    Adds chunk summaries to the chunks grouped by document id.
    Chunk summaries look at the chunk as well as the entire document (or a summary,
    if the document is too long) and describe how the chunk relates to the document.
    """
    # all chunks within a document have the same contextual_rag_reserved_tokens
    if chunks_by_doc[0].contextual_rag_reserved_tokens == 0:
        return

    _enforce_contextual_rag_policy(chunks_by_doc, llm)

    # use values computed in above doc summary section if available
    doc_tokens = doc_tokens or tokenizer.encode(
        chunks_by_doc[0].source_document.get_text_content()
    )
    doc_content = tokenizer_trim_middle(doc_tokens, trunc_doc_chunk_tokens, tokenizer)

# ... (sisa file `add_contextual_summaries` dan seterusnya tetap sama persis) ...
