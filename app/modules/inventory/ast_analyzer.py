import ast
import io
import re
import tokenize
from typing import Any, Dict, List, Set, Tuple


_MODEL_PREFIX_RE = re.compile(
    r"^(gpt-4o(?:-mini)?|gpt-4(?:-turbo)?|gpt-3\.5-turbo|o1-(?:mini|preview)|o3-mini|"
    r"claude-(?:3|3\.5|3\.7|4)[-\w.]*|gemini-[\d.]+[-\w]*|deepseek-[\w.-]+|"
    r"llama[-\d.]+[\w.-]*|text-embedding-[\w.-]+)$",
    re.IGNORECASE,
)

_MODEL_PROVIDER_MAP = {
    "gpt-": "OpenAI",
    "o1-": "OpenAI",
    "o3-": "OpenAI",
    "text-embedding-": "OpenAI",
    "claude-": "Anthropic",
    "gemini-": "Google",
    "deepseek-": "DeepSeek",
    "llama": "Meta/Ollama",
}

_FRAMEWORK_MODULES = {
    "openai": "openai",
    "anthropic": "anthropic",
    "google.genai": "gemini",
    "google.generativeai": "gemini",
    "langchain": "langchain",
    "langchain_core": "langchain",
    "langgraph": "langgraph",
    "crewai": "crewai",
    "autogen": "autogen",
    "llama_index": "llama_index",
    "dify_plugin": "dify-plugin",
    "mcp": "mcp",
    "fastmcp": "FastMCP",
}

_AGENT_CALLABLES = {
    "AgentRunner",
    "WorkflowEngine",
    "CotAgentRunner",
    "FunctionCallAgentRunner",
    "create_react_agent",
    "StateGraph",
}

_VDB_IMPORTS = {"weaviate", "qdrant_client", "pymilvus", "chromadb", "pgvector"}

_JS_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_JS_LINE_COMMENT_RE = re.compile(r"(?<!:)//[^\n]*")


def strip_js_ts_comments(content: str) -> str:
    """Strip /* ... */ and // ... comments from JS/TS code while preserving https:// URLs."""
    no_block = _JS_BLOCK_COMMENT_RE.sub("", content)
    return _JS_LINE_COMMENT_RE.sub("", no_block)


def strip_python_comments_and_docstrings(content: str) -> str:
    """Remove Python # comments and module/class/function docstrings to prevent regex false positives."""
    docstring_lines: Set[int] = set()
    try:
        tree = ast.parse(content)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) and node.body:
                first = node.body[0]
                if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant) and isinstance(first.value.value, str):
                    end_ln = getattr(first, "end_lineno", first.lineno)
                    docstring_lines.update(range(first.lineno, end_ln + 1))
    except SyntaxError:
        pass

    out_lines: List[str] = []
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(content).readline))
        lines = content.splitlines(keepends=True)
        comment_positions: List[Tuple[int, int]] = []
        for tok in tokens:
            if tok.type == tokenize.COMMENT:
                comment_positions.append((tok.start[0], tok.start[1]))
        comment_col_by_line: Dict[int, int] = {}
        for ln, col in comment_positions:
            if ln not in comment_col_by_line or col < comment_col_by_line[ln]:
                comment_col_by_line[ln] = col

        for idx, line in enumerate(lines, start=1):
            if idx in docstring_lines:
                out_lines.append("\n")
                continue
            if idx in comment_col_by_line:
                col = comment_col_by_line[idx]
                out_lines.append(line[:col].rstrip() + "\n")
            else:
                out_lines.append(line)
        return "".join(out_lines)
    except Exception:
        # Fallback: drop pure # lines cleanly
        return "\n".join(
            "" if ln.lstrip().startswith("#") else ln
            for ln in content.splitlines()
        )


def _infer_provider(model_name: str) -> str:
    low = model_name.lower()
    for prefix, prov in _MODEL_PROVIDER_MAP.items():
        if low.startswith(prefix):
            return prov
    return "Unknown"


def _decorator_name(dec: ast.AST) -> str:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        parts = []
        cur: Any = target
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def _const_str(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value.strip()
    return ""


def analyze_python_ast(content: str) -> Dict[str, Any]:
    """
    Parse Python source via ast.parse() and extract structural AI assets:
    imports, @tool/@mcp.tool functions, model kwargs/assignments, agent calls, and API routes.
    """
    result: Dict[str, Any] = {
        "parsed": False,
        "models": [],      # (name, provider, line_no)
        "frameworks": [],  # (name, line_no)
        "agents": [],      # (name, line_no)
        "tools": [],       # (name, line_no)
        "mcps": [],        # (name, line_no)
        "kbs": [],         # (name, line_no)
        "prompts": [],     # (name, line_no)
        "apis": [],        # (path, line_no)
        "stripped_code": "",
    }
    try:
        tree = ast.parse(content)
    except SyntaxError:
        result["stripped_code"] = strip_python_comments_and_docstrings(content)
        return result

    result["parsed"] = True
    result["stripped_code"] = strip_python_comments_and_docstrings(content)

    for node in ast.walk(tree):
        # 1. Real imports (Frameworks, MCP SDKs, Vector DBs)
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0].lower()
                full = alias.name.lower()
                if full in _FRAMEWORK_MODULES:
                    fw = _FRAMEWORK_MODULES[full]
                    if fw in ("mcp", "FastMCP"):
                        result["mcps"].append((fw, node.lineno))
                    else:
                        result["frameworks"].append((fw, node.lineno))
                elif root in _FRAMEWORK_MODULES:
                    fw = _FRAMEWORK_MODULES[root]
                    if fw in ("mcp", "FastMCP"):
                        result["mcps"].append((fw, node.lineno))
                    else:
                        result["frameworks"].append((fw, node.lineno))
                if root in _VDB_IMPORTS:
                    result["kbs"].append((root.replace("_client", ""), node.lineno))

        elif isinstance(node, ast.ImportFrom) and node.module:
            mod_l = node.module.lower()
            root = mod_l.split(".")[0]
            if mod_l in _FRAMEWORK_MODULES or root in _FRAMEWORK_MODULES:
                fw = _FRAMEWORK_MODULES.get(mod_l) or _FRAMEWORK_MODULES[root]
                if fw in ("mcp", "FastMCP"):
                    result["mcps"].append((fw, node.lineno))
                else:
                    result["frameworks"].append((fw, node.lineno))
            if root in _VDB_IMPORTS:
                result["kbs"].append((root.replace("_client", ""), node.lineno))

        # 2. Decorated functions (@tool, @function_tool, @mcp.tool, @router.post(...))
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                dname = _decorator_name(dec)
                dlow = dname.lower()
                if dlow in ("tool", "function_tool") or dlow.endswith(".tool"):
                    if "mcp" in dlow:
                        result["mcps"].append((node.name, node.lineno))
                    else:
                        result["tools"].append((node.name, node.lineno))
                if isinstance(dec, ast.Call) and any(
                    dlow.endswith(sfx) for sfx in (".post", ".get", ".put", ".route")
                ) and dec.args:
                    route = _const_str(dec.args[0])
                    if route:
                        result["apis"].append((route, node.lineno))

        # 3. Direct Assignments (model_name = "gpt-4o", system_prompt = "...")
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    t_name = tgt.id
                    t_low = t_name.lower()
                    if t_low in ("system_prompt", "prompt_template", "role_prompt", "chat_prompt"):
                        result["prompts"].append((t_low, node.lineno))
                    elif t_low in ("vector_store", "vector_db", "retrieval_config", "knowledge_setting"):
                        val = _const_str(node.value)
                        result["kbs"].append((val.lower() if val else t_low, node.lineno))
                    elif any(k in t_low for k in ("model", "llm")):
                        val = _const_str(node.value)
                        if val and _MODEL_PREFIX_RE.match(val):
                            result["models"].append((val.lower(), _infer_provider(val), node.lineno))

        # 4. Call expressions (client.chat(..., model="gpt-4o"), AgentRunner(), FastMCP())
        elif isinstance(node, ast.Call):
            cname = _decorator_name(node.func)
            leaf = cname.split(".")[-1]
            if leaf in _AGENT_CALLABLES:
                result["agents"].append((leaf, node.lineno))
            elif leaf in ("FastMCP", "McpClient", "ClientSession"):
                result["mcps"].append((leaf, node.lineno))
            for kw in node.keywords:
                if kw.arg and any(k in kw.arg.lower() for k in ("model", "llm")):
                    val = _const_str(kw.value)
                    if val and _MODEL_PREFIX_RE.match(val):
                        result["models"].append((val.lower(), _infer_provider(val), node.lineno))

    return result
