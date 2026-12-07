# Embedding provider

Embedding configuration is required when the selected execution graph contains
the `index` node or a command uses the Index capability. Direct review and
triage commands can run without embeddings when their selected nodes do not use
that capability.

Embeddings are configured explicitly under a top-level `embedding_provider`
block in the trusted configuration file selected with `--config PATH`.
This keeps chat-only providers such as Anthropic, Gemini, and Bedrock Mantle
from needing embedding credentials or embedding model settings.

```yaml
llm_provider:
  name: "anthropic"
  model: "<claude-model-id>"

embedding_provider:
  name: "openai"
  code_embedding_model: "text-embedding-3-large"
  docs_embedding_model: "text-embedding-3-large"

metis_engine:
  embed_dim: 3072
```

For the PostgreSQL backend, `pgvector_use_halfvec` defaults to `auto`. This
uses pgvector `halfvec` storage when `embed_dim` is above the normal-vector
HNSW limit, for example 3072-dimensional embeddings. Set it to `true` or
`false` to force a specific behavior.

The `embedding_provider` block uses the embedding provider's own config keys.
For OpenAI-compatible providers (`openai`, `ollama`, `llamacpp`, `vllm`) use
`code_embedding_model` and `docs_embedding_model`. Azure OpenAI also requires
`code_deployment` and `docs_deployment`. Bedrock requires `region` and any
AWS credential settings needed by your environment.

Index operations require `code_embedding_model`, `docs_embedding_model`, and
the provider-specific connection settings. Review and triage nodes that do not
use the Index capability do not require an embedding model.

## Query and document templates

Some embedding models expect an instruction in the input text that says whether
it is a search query or an indexed document. Configure that format for each
index with `code_embedding_templates` and `docs_embedding_templates`. Every
built-in embedding provider accepts both keys. Each takes an optional `query`
template, applied to retrieval queries such as `index_search`, and an optional
`document` template, applied to indexed chunks during index builds and updates.

To use Gemini Embedding 2, set `GEMINI_API_KEY` and configure Google's
[OpenAI-compatible embeddings endpoint](https://ai.google.dev/gemini-api/docs/openai#embeddings).
Disable client-side tokenization for both indexes so Google receives the
formatted text.

```yaml
embedding_provider:
  name: "openai"
  base_url: "https://generativelanguage.googleapis.com/v1beta/openai/"
  api_key_env: "GEMINI_API_KEY"
  code_embedding_model: "gemini-embedding-2"
  docs_embedding_model: "gemini-embedding-2"
  code_extra_kwargs:
    check_embedding_ctx_length: false
  docs_extra_kwargs:
    check_embedding_ctx_length: false
  code_embedding_templates:
    query: "task: code retrieval | query: {text}"
    document: "title: none | text: {text}"
  docs_embedding_templates:
    query: "task: question answering | query: {text}"
    document: "title: none | text: {text}"
```

A template must contain `{text}` exactly once. Metis replaces only that
placeholder and leaves other braces unchanged. Without a template, text is sent
unchanged, which suits models that take no instructions, such as
`text-embedding-3-large`. Use the format from the model's documentation; for
example, `nomic-embed-text` expects `search_query: {text}` and
`search_document: {text}`.

The document template wraps the text LlamaIndex embeds for a chunk, including
its metadata header such as `file_path`. Usage estimates include the formatted
text. If the embedding client splits long inputs, it applies its split after
formatting. Keep each formatted input within the model's context window when
every chunk needs the full instruction.

Stored vectors keep the document format they were built with, and Metis does
not record it. Rebuild the index after adding, changing, or removing a
`document` template. For PostgreSQL, select a fresh schema with
`--project-schema` so retrieval uses only the newly embedded chunks.

Keep live credentials out of committed config. For local smoke tests, put
provider YAMLs and any `.env` file under ignored local paths such as
`local-tests/` and `.env`.
