from pathlib import Path

from app.modules.inventory.models import AssetType
from app.modules.inventory.scanner import scan_project


def test_python_ast_ignores_comments_and_docstrings_and_detects_real_calls(tmp_path: Path):
    (tmp_path / "service.py").write_text(
        '''"""
This docstring mentions gpt-4o, claude-3.5-sonnet, and langchain just as documentation.
"""
# TODO: maybe migrate to deepseek-chat or ollama later
from langgraph.graph import StateGraph
from mcp.server.fastmcp import FastMCP

def call_real_llm(client):
    return client.chat(model="gemini-2.5-flash")

@mcp.tool()
def fetch_customer_docs(query: str):
    return query
''',
        encoding="utf-8",
    )
    # Also ensure JS/TS comments are ignored while real URLs remain
    (tmp_path / "client.ts").write_text(
        '''
// Comment mentioning https://api.openai.com/v1/chat/completions and gpt-4o
/* multi-line comment with claude-3-opus and weaviate */
export const ENDPOINT = "https://api.openai.com/v1/responses";
''',
        encoding="utf-8",
    )
    # Docs/demos directory should be skipped completely
    demo_dir = tmp_path / "packages" / "dify-ui-docs" / "demos"
    demo_dir.mkdir(parents=True)
    (demo_dir / "sample.tsx").write_text('export const URL = "https://api.dify.ai/v1/chat-messages";', encoding="utf-8")

    report = scan_project(str(tmp_path))

    model_names = {a.name for a in report.get_assets_by_type(AssetType.MODEL)}
    assert "gemini-2.5-flash" in model_names
    assert "gpt-4o" not in model_names
    assert "claude-3.5-sonnet" not in model_names
    assert "deepseek-chat" not in model_names
    assert "claude-3-opus" not in model_names

    # Verify AST detection metadata and line numbers
    gemini = next(a for a in report.get_assets_by_type(AssetType.MODEL) if a.name == "gemini-2.5-flash")
    assert gemini.metadata["detection_method"] == "python_ast"
    assert gemini.line_number == 9

    fw_names = {a.name for a in report.get_assets_by_type(AssetType.FRAMEWORK)}
    assert "langgraph" in fw_names

    mcp_names = {a.name for a in report.get_assets_by_type(AssetType.MCP)}
    assert "fetch_customer_docs" in mcp_names

    api_names = {a.name for a in report.get_assets_by_type(AssetType.API)}
    assert "https://api.openai.com/v1/responses" in api_names
    assert "https://api.openai.com/v1/chat/completions" not in api_names
    assert "https://api.dify.ai/v1/chat-messages" not in api_names
