from concurrent.futures import ThreadPoolExecutor
import json
import re
from pathlib import Path
from typing import List, Dict, Set, Optional, Tuple, Any

import yaml

from app.modules.inventory.models import Asset, AssetType, InventoryReport, AssetRelationship
from app.modules.inventory.ast_analyzer import analyze_python_ast, strip_js_ts_comments
from app.modules.inventory.risk import analyze_risks_and_paths


class InventoryExtractor:
    """Extracts AI assets, AI BOM, MCP/Infra, relationships, lineage, and risk paths."""

    MODEL_PATTERNS: List[Tuple[str, str, str]] = [
        # (regex, normalized_name_or_capture, provider)
        (r"\b(gpt-4o(?:-mini)?|gpt-4(?:-turbo)?|gpt-3\.5-turbo|o1-(?:mini|preview)|o3-mini)\b", "capture", "OpenAI"),
        (r"\b(claude-(?:3|3\.5|3\.7|4)[-\w.]*)\b", "capture", "Anthropic"),
        (r"\b(gemini-[\d.]+[-\w]*)\b", "capture", "Google"),
        (r"\b(deepseek-[\w.-]+)\b", "capture", "DeepSeek"),
        (r"\b(llama[-\d.]+[\w.-]*)\b", "capture", "Meta/Ollama"),
        (r"\b(text-embedding-[\w.-]+)\b", "capture", "OpenAI"),
        (r"\bopenai\b", "openai", "OpenAI"),
        (r"\banthropic\b", "anthropic", "Anthropic"),
        (r"\bgemini\b", "gemini", "Google"),
        (r"\bollama\b", "ollama", "Ollama"),
        (r"\bbedrock\b", "aws-bedrock", "AWS"),
        (r"\bazure_openai\b", "azure-openai", "Azure"),
        (r"\bhuggingface\b", "huggingface", "HuggingFace"),
    ]

    FRAMEWORK_PATTERNS: List[Tuple[str, str]] = [
        (r"\blangchain\b", "langchain"),
        (r"\blanggraph\b", "langgraph"),
        (r"\bcrewai\b", "crewai"),
        (r"\bautogen\b", "autogen"),
        (r"\bllama[_-]index\b", "llama_index"),
        (r"\bdify[-_]plugin\b", "dify-plugin"),
        (r"\bdify[-_]agent\b", "dify-agent"),
        (r"\bopenai[-_]agents\b", "openai-agents-sdk"),
    ]

    AGENT_PATTERNS: List[str] = [
        r"\bAgentRunner\b",
        r"\bWorkflowEngine\b",
        r"\bCotAgentRunner\b",
        r"\bFunctionCallAgentRunner\b",
        r"\bagent_config\b",
        r"\bagent_definition\b",
        r"\bcreate_react_agent\b",
        r"\bStateGraph\b",
    ]

    KNOWLEDGE_BASE_PATTERNS: List[str] = [
        r"\bvector_store\b",
        r"\bretrieval_config\b",
        r"\bknowledge_setting\b",
        r"\bembedding_model\b",
        r"\bvector_db\b",
        r"\bweaviate\b",
        r"\bqdrant\b",
        r"\bmilvus\b",
        r"\bpgvector\b",
        r"\bchromadb\b",
    ]

    PROMPT_PATTERNS: List[str] = [
        r"\bsystem_prompt\b",
        r"\bprompt_template\b",
        r"\btemplate_string\b",
        r"\brole_prompt\b",
        r"\bSYSTEM_PROMPT\b",
        r"\bchat_prompt\b",
    ]

    API_PATTERNS: List[str] = [
        r"https?://[a-zA-Z0-9._:/-]+",
        r"/v1/(?:chat-messages|completion-messages|workflows/run|messages|chat/completions)",
        r"@(?:app|router|api_bp|service_api_ns)\.(?:post|get|put|route)\([\"']([^\"']+)[\"']",
        r"api\.add_resource\([^,]+,\s*[\"']([^\"']+)[\"']",
    ]

    DATASET_PATTERNS: List[str] = [
        r"\bdocument_repository\b",
        r"\bdataset_id\b",
        r"\bDataset\(",
    ]

    TOOL_PATTERNS: List[str] = [
        r"@tool(?:\([^)]*\))?\s*\r?\n\s*(?:async\s+)?def\s+(\w+)",
        r"@function_tool(?:\([^)]*\))?\s*\r?\n\s*(?:async\s+)?def\s+(\w+)",
        r"\bcode_interpreter\b",
    ]

    MCP_PATTERNS: List[str] = [
        r"\bmcpServers\b",
        r"\bFastMCP\b",
        r"@mcp\.tool\b",
        r"\bmcp_server\b",
        r"\bMcpClient\b",
        r"\bClientSession\b",
        r"\bmcp_tool\b",
    ]

    INFRA_PATTERNS: List[str] = [
        r"\bsagemaker\b",
        r"\bvertexai\b",
        r"\bssrf_proxy\b",
        r"\bsandbox\b",
        r"\bpgvector\b",
        r"\belasticsearch\b",
        r"\bkubernetes\b",
    ]

    AI_BOM_PACKAGES: Dict[str, str] = {
        "openai": "OpenAI SDK",
        "anthropic": "Anthropic SDK",
        "google-genai": "Google Gemini SDK",
        "google-generativeai": "Google Gemini SDK",
        "langchain": "LangChain",
        "langchain-core": "LangChain Core",
        "langgraph": "LangGraph",
        "llama-index": "LlamaIndex",
        "crewai": "CrewAI",
        "pyautogen": "AutoGen",
        "autogen": "AutoGen",
        "mcp": "Model Context Protocol SDK",
        "fastmcp": "FastMCP",
        "chromadb": "Chroma Vector DB",
        "qdrant-client": "Qdrant Vector DB",
        "weaviate-client": "Weaviate Vector DB",
        "pymilvus": "Milvus Vector DB",
        "pgvector": "pgvector",
        "tiktoken": "Tiktoken",
        "transformers": "HuggingFace Transformers",
        "torch": "PyTorch",
        "httpx": "HTTPX Client",
        "playwright": "Playwright Browser",
        "dify-plugin": "Dify Plugin SDK",
    }

    ANALYZABLE_EXTENSIONS: Set[str] = {
        ".py", ".js", ".ts", ".tsx", ".jsx", ".yaml", ".yml", ".json", ".toml", ".txt", ".md", ".env"
    }

    MAX_FILE_BYTES = 256 * 1024  # 256 KB cap to avoid huge generated/lock blobs

    _COMPILED_MODELS = [
        (re.compile(p, re.IGNORECASE), tgt, prov, anchor)
        for (p, tgt, prov), anchor in zip(MODEL_PATTERNS, [
            "gpt-", "claude-", "gemini-", "deepseek-", "llama", "text-embedding-",
            "openai", "anthropic", "gemini", "ollama", "bedrock", "azure_openai", "huggingface",
        ])
    ]
    _COMPILED_FRAMEWORKS = [
        (re.compile(p, re.IGNORECASE), fw, anchor)
        for (p, fw), anchor in zip(FRAMEWORK_PATTERNS, [
            "langchain", "langgraph", "crewai", "autogen", "llama", "dify", "dify", "openai",
        ])
    ]
    _COMPILED_AGENTS = [(re.compile(p), a) for p, a in zip(AGENT_PATTERNS, [
        "AgentRunner", "WorkflowEngine", "CotAgentRunner", "FunctionCallAgentRunner",
        "agent_config", "agent_definition", "create_react_agent", "StateGraph",
    ])]
    _COMPILED_KBS = [(re.compile(p, re.IGNORECASE), a) for p, a in zip(KNOWLEDGE_BASE_PATTERNS, [
        "vector_store", "retrieval_config", "knowledge_setting", "embedding_model",
        "vector_db", "weaviate", "qdrant", "milvus", "pgvector", "chromadb",
    ])]
    _COMPILED_PROMPTS = [(re.compile(p), a) for p, a in zip(PROMPT_PATTERNS, [
        "system_prompt", "prompt_template", "template_string", "role_prompt", "SYSTEM_PROMPT", "chat_prompt",
    ])]
    _COMPILED_APIS = [(re.compile(p), a) for p, a in zip(API_PATTERNS, ["http", "/v1/", "@", "add_resource"])]
    _COMPILED_DATASETS = [(re.compile(p, re.IGNORECASE), a) for p, a in zip(DATASET_PATTERNS, [
        "document_repository", "dataset_id", "dataset(",
    ])]
    _COMPILED_TOOLS = [(re.compile(p), a) for p, a in zip(TOOL_PATTERNS, [
        "@tool", "@function_tool", "code_interpreter",
    ])]
    _COMPILED_MCPS = [(re.compile(p), a) for p, a in zip(MCP_PATTERNS, [
        "mcpServers", "FastMCP", "@mcp.tool", "mcp_server", "McpClient", "ClientSession", "mcp_tool",
    ])]
    _COMPILED_INFRA = [(re.compile(p, re.IGNORECASE), a) for p, a in zip(INFRA_PATTERNS, [
        "sagemaker", "vertexai", "ssrf_proxy", "sandbox", "pgvector", "elasticsearch", "kubernetes",
    ])]

    # Fast single-pass keyword pre-filter to skip files with zero AI/security keywords
    _FAST_PREFILTER = re.compile(
        r"gpt-|claude-|gemini|deepseek|llama|text-embedding|openai|anthropic|ollama|bedrock|azure_openai|huggingface|"
        r"langchain|langgraph|crewai|autogen|llama_index|llama-index|dify[-_]|"
        r"AgentRunner|WorkflowEngine|agent_config|agent_definition|create_react_agent|StateGraph|"
        r"vector_store|retrieval_config|knowledge_setting|embedding_model|vector_db|weaviate|qdrant|milvus|pgvector|chromadb|"
        r"system_prompt|prompt_template|template_string|role_prompt|chat_prompt|"
        r"https?://|/v1/|@tool|@function_tool|BuiltinTool|WorkflowTool|ApiTool|McpTool|_tool\(|code_interpreter|"
        r"mcpServers|FastMCP|@mcp|mcp_server|McpClient|ClientSession|mcp_tool|"
        r"sagemaker|vertexai|ssrf_proxy|sandbox|elasticsearch|kubernetes|document_repository|dataset_id|Dataset\(|\.csv|\.parquet|\.jsonl",
        re.IGNORECASE,
    )

    RELATIONSHIP_PATTERNS = {
        AssetType.AGENT: [
            (re.compile(r"model[_\s-]?name\s*[:=]\s*[\"']([^\"']+)[\"']", re.IGNORECASE), AssetType.MODEL, "uses"),
            (re.compile(r"\bllm\s*[:=]\s*[\"']?([\w.-]+)", re.IGNORECASE), AssetType.MODEL, "uses"),
            (re.compile(r"system_prompt\s*[:=]\s*([\w_]+)", re.IGNORECASE), AssetType.PROMPT, "uses"),
            (re.compile(r"(?:knowledge_base|vector_store)\s*[:=]\s*[\"']?([\w.-]+)", re.IGNORECASE), AssetType.KNOWLEDGE_BASE, "reads_from"),
            (re.compile(r"embedding_model\s*[:=]\s*[\"']([^\"']+)[\"']", re.IGNORECASE), AssetType.MODEL, "uses"),
            (re.compile(r"\bmcp[_-]?server\s*[:=]\s*[\"']([^\"']+)[\"']", re.IGNORECASE), AssetType.MCP, "connects_to"),
        ],
        AssetType.TOOL: [
            (re.compile(r"https?://[a-zA-Z0-9._:/-]+", re.IGNORECASE), AssetType.API, "calls"),
            (re.compile(r"api[_\s-]?endpoint\s*[:=]\s*[\"']([^\"']+)[\"']", re.IGNORECASE), AssetType.API, "calls"),
        ],
        AssetType.MCP: [
            (re.compile(r"https?://[a-zA-Z0-9._:/-]+", re.IGNORECASE), AssetType.API, "connects_to"),
        ],
    }

    def __init__(self, project_path: str):
        self.project_path = Path(project_path).resolve()
        self._rel_file_cache: Dict[str, str] = {}

    def _read_candidate(self, rel_file: str) -> Optional[Tuple[str, Path, str]]:
        file_path = self.project_path / rel_file
        fname_lower = file_path.name.lower()
        if fname_lower in ("pnpm-lock.yaml", "package-lock.json", "yarn.lock", "poetry.lock", "uv.lock"):
            return None
        is_data_file = file_path.suffix.lower() in (".csv", ".parquet", ".jsonl")
        if not is_data_file and file_path.suffix.lower() not in self.ANALYZABLE_EXTENSIONS and not fname_lower.startswith(".env") and "dockerfile" not in fname_lower:
            return None
        try:
            if not file_path.exists():
                return None
            if is_data_file:
                return (rel_file, file_path, "")
            if file_path.stat().st_size > self.MAX_FILE_BYTES:
                return None
            content = file_path.read_text(encoding="utf-8", errors="ignore")
            return (rel_file, file_path, content)
        except Exception:
            return None

    @staticmethod
    def _is_dify_tool_yaml(rel_file: str) -> bool:
        norm_rel = "/" + rel_file.replace("\\", "/").lstrip("/").lower()
        if not norm_rel.endswith((".yml", ".yaml")) or "/builtin_tool/" not in norm_rel:
            return False
        if norm_rel.endswith("/_position.yaml"):
            return False
        after_builtin = norm_rel.split("/builtin_tool/", 1)[1]
        return "/tools/" in f"/{after_builtin}"

    def extract(self, report: InventoryReport) -> InventoryReport:
        """Extract AI assets, AI BOM, infra/MCP, relationships, lineage, and risk paths."""
        seen_by_key: Dict[Tuple[AssetType, str], Asset] = {}
        file_to_assets: Dict[str, List[Asset]] = {}
        self._rel_file_cache = {}

        chunk_size = 500
        with ThreadPoolExecutor(max_workers=12) as pool:
            for start in range(0, len(report.scanned_files), chunk_size):
                batch = report.scanned_files[start:start + chunk_size]
                for item in pool.map(self._read_candidate, batch):
                    if item is None:
                        continue
                    rel_file, file_path, content = item
                    fname_lower = file_path.name.lower()

                    if file_path.suffix.lower() in (".csv", ".parquet", ".jsonl"):
                        self._register_asset(
                            report, file_path.name, AssetType.DATASET, rel_file, content,
                            seen_by_key, file_to_assets,
                            metadata={"detection_method": "data_file", "category": "dataset"},
                        )

                    if self._is_dify_tool_yaml(rel_file):
                        self._extract_dify_tool_yaml(report, rel_file, content, seen_by_key, file_to_assets)

                    if fname_lower in ("pyproject.toml", "package.json") or (fname_lower.startswith("requirements") and fname_lower.endswith(".txt")):
                        self._extract_bom_from_manifest(report, file_path, rel_file, content, seen_by_key, file_to_assets)

                    if "docker-compose" in fname_lower and file_path.suffix.lower() in (".yml", ".yaml"):
                        self._extract_docker_compose(report, rel_file, content, seen_by_key, file_to_assets)

                    if file_path.suffix.lower() in (".yml", ".yaml") and ("kind: app" in content or "workflow:" in content or "model_config:" in content):
                        self._extract_yaml_ai_config(report, rel_file, content, seen_by_key, file_to_assets)

                    if file_path.suffix.lower() == ".json" and "mcpServers" in content:
                        self._extract_mcp_json(report, rel_file, content, seen_by_key, file_to_assets)

                    if content:
                        scan_text = content
                        suffix = file_path.suffix.lower()
                        if suffix == ".py":
                            ast_info = analyze_python_ast(content)
                            self._register_python_ast_assets(
                                report, rel_file, content, ast_info, seen_by_key, file_to_assets
                            )
                            scan_text = ast_info.get("stripped_code") or content
                        elif suffix in (".js", ".ts", ".tsx", ".jsx"):
                            scan_text = strip_js_ts_comments(content)

                        self._extract_file_patterns(
                            report, rel_file, scan_text, seen_by_key, file_to_assets,
                            skip_same_file_dups=(suffix == ".py"),
                        )
                    if rel_file in file_to_assets and any(a.asset_type in (AssetType.AGENT, AssetType.TOOL, AssetType.MCP) for a in file_to_assets[rel_file]):
                        self._rel_file_cache[rel_file] = content

        self._detect_relationships(report, file_to_assets)
        self._rel_file_cache.clear()
        self._compute_data_lineage(report)
        analyze_risks_and_paths(report)
        return report

    def _register_asset(
        self,
        report: InventoryReport,
        name: str,
        asset_type: AssetType,
        source_file: str,
        content: str,
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
        metadata: Optional[Dict[str, Any]] = None,
        ownership: str = "known",
        line_number_override: Optional[int] = None,
        skip_same_file_dups: bool = False,
    ) -> Asset:
        norm_name = name.strip()
        if len(norm_name) > 80:
            norm_name = norm_name[:77] + "..."
        key = (asset_type, norm_name.lower())

        if key in seen_by_key:
            existing = seen_by_key[key]
            already_in_file = existing in file_to_assets.get(source_file, [])
            if skip_same_file_dups and already_in_file:
                return existing
            existing.metadata["occurrences"] = int(existing.metadata.get("occurrences", 1)) + 1
            files_list = existing.metadata.setdefault("files", [existing.source_file])
            if source_file not in files_list and len(files_list) < 20:
                files_list.append(source_file)
            file_to_assets.setdefault(source_file, [])
            if not already_in_file:
                file_to_assets[source_file].append(existing)
            return existing

        line_number = line_number_override or 0
        context = ""
        if line_number_override and content:
            lines = content.splitlines()
            if 1 <= line_number_override <= len(lines):
                context = lines[line_number_override - 1].strip()[:200]
        if not context:
            search_token = norm_name.rstrip(".").lower()
            if search_token:
                idx = content.lower().find(search_token)
                if idx != -1:
                    line_number = line_number or (content[:idx].count("\n") + 1)
                    line_start = content.rfind("\n", 0, idx) + 1
                    line_end = content.find("\n", idx)
                    if line_end == -1:
                        line_end = len(content)
                    context = content[line_start:line_end].strip()[:200]

        meta = {"detection_method": "pattern_match", "occurrences": 1, "files": [source_file]}
        if metadata:
            meta.update(metadata)

        asset = Asset(
            name=norm_name,
            asset_type=asset_type,
            source_file=source_file,
            line_number=line_number,
            context=context,
            metadata=meta,
            ownership=ownership,
        )
        seen_by_key[key] = asset
        report.add_asset(asset)
        file_to_assets.setdefault(source_file, []).append(asset)
        return asset

    def _register_python_ast_assets(
        self,
        report: InventoryReport,
        rel_file: str,
        content: str,
        ast_info: Dict[str, Any],
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
    ) -> None:
        if not ast_info.get("parsed"):
            return
        for name, provider, ln in ast_info.get("models", []):
            ownership = "shadow" if provider in ("DeepSeek", "OpenRouter") else "known"
            self._register_asset(
                report, name, AssetType.MODEL, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "python_ast", "provider": provider, "category": "model"},
                ownership=ownership,
                line_number_override=ln,
            )
        for fw_name, ln in ast_info.get("frameworks", []):
            self._register_asset(
                report, fw_name, AssetType.FRAMEWORK, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "python_ast", "category": "framework"},
                line_number_override=ln,
            )
        for ag_name, ln in ast_info.get("agents", []):
            self._register_asset(
                report, ag_name, AssetType.AGENT, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "python_ast", "category": "agent"},
                line_number_override=ln,
            )
        for tl_name, ln in ast_info.get("tools", []):
            self._register_asset(
                report, tl_name, AssetType.TOOL, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "python_ast", "category": "tool"},
                line_number_override=ln,
            )
        for mcp_name, ln in ast_info.get("mcps", []):
            self._register_asset(
                report, mcp_name, AssetType.MCP, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "python_ast", "category": "mcp"},
                line_number_override=ln,
            )
        for kb_name, ln in ast_info.get("kbs", []):
            self._register_asset(
                report, kb_name, AssetType.KNOWLEDGE_BASE, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "python_ast", "category": "knowledge_base"},
                line_number_override=ln,
            )
        for pr_name, ln in ast_info.get("prompts", []):
            self._register_asset(
                report, pr_name, AssetType.PROMPT, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "python_ast", "category": "prompt"},
                line_number_override=ln,
            )
        for api_name, ln in ast_info.get("apis", []):
            self._register_asset(
                report, api_name, AssetType.API, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "python_ast", "category": "api"},
                line_number_override=ln,
            )

    def _extract_file_patterns(
        self,
        report: InventoryReport,
        rel_file: str,
        content: str,
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
        skip_same_file_dups: bool = False,
    ) -> None:
        def _reg(name: str, atype: AssetType, meta: Dict[str, Any], own: str = "known") -> None:
            self._register_asset(
                report, name, atype, rel_file, content,
                seen_by_key, file_to_assets,
                metadata=meta, ownership=own,
                skip_same_file_dups=skip_same_file_dups,
            )

        c_low = content.lower()
        for regex, target, provider, anchor in self._COMPILED_MODELS:
            if anchor not in c_low:
                continue
            for m in regex.findall(content):
                name = m if target == "capture" else target
                if isinstance(name, tuple):
                    name = name[0]
                ownership = "shadow" if provider in ("DeepSeek", "OpenRouter") else "known"
                _reg(name.lower(), AssetType.MODEL, {"provider": provider, "category": "model"}, own=ownership)

        for regex, fw_name, anchor in self._COMPILED_FRAMEWORKS:
            if anchor not in c_low:
                continue
            if regex.search(content):
                _reg(fw_name, AssetType.FRAMEWORK, {"category": "framework"})

        for regex, anchor in self._COMPILED_AGENTS:
            if anchor not in content:
                continue
            for m in regex.findall(content):
                name = m if isinstance(m, str) else m[0]
                _reg(name, AssetType.AGENT, {"category": "agent"})

        for regex, anchor in self._COMPILED_KBS:
            if anchor not in c_low:
                continue
            for m in regex.findall(content):
                name = m if isinstance(m, str) else m[0]
                _reg(name.lower(), AssetType.KNOWLEDGE_BASE, {"category": "knowledge_base"})

        for regex, anchor in self._COMPILED_PROMPTS:
            if anchor not in content:
                continue
            for m in regex.findall(content):
                name = m if isinstance(m, str) else m[0]
                _reg(name.lower(), AssetType.PROMPT, {"category": "prompt"})

        # Skip API & pattern noise on markdown/plain text documentation files
        is_doc = rel_file.lower().endswith((".md", ".txt"))
        if not is_doc:
            for regex, anchor in self._COMPILED_APIS:
                if anchor not in c_low:
                    continue
                for m in regex.findall(content):
                    val = m if isinstance(m, str) else m[0]
                    val_l = val.lower()
                    if any(noise in val_l for noise in ("w3.org", "schemas.", "json-schema", "apache.org", "opensource.org", "mozilla.org", "github.com/", "dify.test", "example.com", "example.org", "localhost:3000", "127.0.0.1:3000")):
                        continue
                    if val_l.startswith("http") and not any(k in val_l for k in ("api.openai", "api.anthropic", "generativelanguage.googleapis", "openrouter.ai", "11434", "/v1/", "mcp", "webhook")):
                        continue
                    _reg(val, AssetType.API, {"category": "api"})

        for regex, anchor in self._COMPILED_DATASETS:
            if anchor not in c_low:
                continue
            for m in regex.findall(content):
                val = m if isinstance(m, str) else m[0]
                _reg(val.lower(), AssetType.DATASET, {"category": "dataset"})

        for regex, anchor in self._COMPILED_TOOLS:
            if anchor not in content:
                continue
            for m in regex.findall(content):
                val = m if isinstance(m, str) else m[0]
                _reg(val, AssetType.TOOL, {"category": "tool"})

        for regex, anchor in self._COMPILED_MCPS:
            if anchor not in content:
                continue
            for m in regex.findall(content):
                val = m if isinstance(m, str) else m[0]
                _reg(val, AssetType.MCP, {"category": "mcp"})

        for regex, anchor in self._COMPILED_INFRA:
            if anchor not in c_low:
                continue
            for m in regex.findall(content):
                val = m if isinstance(m, str) else m[0]
                _reg(val.lower(), AssetType.INFRA, {"category": "infra"})

    def _extract_bom_from_manifest(
        self,
        report: InventoryReport,
        file_path: Path,
        rel_file: str,
        content: str,
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
    ) -> None:
        fname = file_path.name.lower()
        found_pkgs: List[Tuple[str, str]] = []

        if fname == "package.json":
            try:
                data = json.loads(content)
                for sec in ("dependencies", "devDependencies"):
                    deps = data.get(sec, {})
                    if isinstance(deps, dict):
                        for pkg, ver in deps.items():
                            found_pkgs.append((pkg.lower(), str(ver)))
            except Exception:
                pass
        elif fname.startswith("requirements"):
            for line in content.splitlines():
                line = line.strip().split("#")[0].strip()
                if not line:
                    continue
                m = re.match(r"^([a-zA-Z0-9_.-]+)\s*([=~<>!]+.*)?$", line)
                if m:
                    found_pkgs.append((m.group(1).lower(), (m.group(2) or "unpinned").strip()))
        elif fname == "pyproject.toml":
            for m in re.findall(r"[\"']([a-zA-Z0-9_.-]+)\s*([=~<>!][^\"']*)?[\"']", content):
                found_pkgs.append((m[0].lower(), (m[1] or "unpinned").strip()))

        for pkg, ver in found_pkgs:
            if pkg in self.AI_BOM_PACKAGES or any(k in pkg for k in ("openai", "anthropic", "langchain", "llama", "dify", "mcp", "qdrant", "weaviate", "milvus")):
                label = self.AI_BOM_PACKAGES.get(pkg, pkg)
                bom_entry = {"package": pkg, "label": label, "version": ver, "source_file": rel_file}
                if bom_entry not in report.bom_items:
                    report.bom_items.append(bom_entry)
                atype = AssetType.MCP if "mcp" in pkg else AssetType.KNOWLEDGE_BASE if "vdb" in pkg else AssetType.FRAMEWORK
                self._register_asset(
                    report, pkg, atype, rel_file, content,
                    seen_by_key, file_to_assets,
                    metadata={"detection_method": "ai_bom", "version": ver, "label": label},
                )

    def _extract_dify_tool_yaml(
        self,
        report: InventoryReport,
        rel_file: str,
        content: str,
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
    ) -> None:
        try:
            data = yaml.safe_load(content)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        ident = data.get("identity")
        if isinstance(ident, dict) and ident.get("name"):
            name = str(ident["name"])
            provider = str(ident.get("author", "dify-builtin"))
            self._register_asset(
                report, name, AssetType.TOOL, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "dify_tool_yaml", "provider": provider, "category": "tool"},
            )

    def _extract_docker_compose(
        self,
        report: InventoryReport,
        rel_file: str,
        content: str,
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
    ) -> None:
        try:
            data = yaml.safe_load(content)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        services = data.get("services")
        if not isinstance(services, dict):
            return
        ai_infra_hints = ("api", "worker", "web", "sandbox", "ssrf", "weaviate", "qdrant", "milvus", "pgvector", "chroma", "ollama", "redis", "postgres", "elasticsearch")
        for svc_name, svc_cfg in services.items():
            if not isinstance(svc_cfg, dict):
                continue
            image = str(svc_cfg.get("image", ""))
            if any(h in svc_name.lower() or h in image.lower() for h in ai_infra_hints):
                atype = AssetType.KNOWLEDGE_BASE if any(v in svc_name.lower() or v in image.lower() for v in ("weaviate", "qdrant", "milvus", "pgvector", "chroma")) else AssetType.INFRA
                self._register_asset(
                    report, svc_name, atype, rel_file, content,
                    seen_by_key, file_to_assets,
                    metadata={"detection_method": "docker_compose", "image": image, "ports": svc_cfg.get("ports", [])},
                )

    def _extract_yaml_ai_config(
        self,
        report: InventoryReport,
        rel_file: str,
        content: str,
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
    ) -> None:
        try:
            data = yaml.safe_load(content)
        except Exception:
            return
        if not isinstance(data, dict):
            return
        app_block = data.get("app")
        if isinstance(app_block, dict) and app_block.get("name"):
            agent_name = str(app_block["name"])
            agent_asset = self._register_asset(
                report, agent_name, AssetType.AGENT, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "dify_dsl", "mode": app_block.get("mode", "unknown")},
            )
            mc = data.get("model_config") or {}
            if isinstance(mc, dict):
                model_info = mc.get("model") or {}
                if isinstance(model_info, dict) and model_info.get("name"):
                    m_asset = self._register_asset(
                        report, str(model_info["name"]), AssetType.MODEL, rel_file, content,
                        seen_by_key, file_to_assets,
                        metadata={"provider": model_info.get("provider", "unknown")},
                    )
                    report.add_relationship(AssetRelationship(agent_asset, m_asset, "uses"))

    def _extract_mcp_json(
        self,
        report: InventoryReport,
        rel_file: str,
        content: str,
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
    ) -> None:
        try:
            data = json.loads(content)
        except Exception:
            return
        servers = data.get("mcpServers")
        if not isinstance(servers, dict):
            return
        for srv_name, cfg in servers.items():
            self._register_asset(
                report, f"mcp:{srv_name}", AssetType.MCP, rel_file, content,
                seen_by_key, file_to_assets,
                metadata={"detection_method": "mcp_config", "command": cfg.get("command") if isinstance(cfg, dict) else None},
                ownership="shadow",
            )

    def _detect_relationships(self, report: InventoryReport, file_to_assets: Dict[str, List[Asset]]) -> None:
        """Detect intra-file, co-occurrence, and cross-file relationships."""
        # 1. Pattern-based and co-occurrence within the same source file
        for source_file, assets in file_to_assets.items():
            content = self._rel_file_cache.get(source_file, "")
            if content:
                self._detect_file_relationships(report, content, assets)

            # Same-file co-occurrence: Agent -> Model/Prompt/KB/Tool/MCP/API in same file
            agents = [a for a in assets if a.asset_type == AssetType.AGENT]
            others = [a for a in assets if a.asset_type in (
                AssetType.MODEL, AssetType.PROMPT, AssetType.KNOWLEDGE_BASE,
                AssetType.TOOL, AssetType.MCP, AssetType.API, AssetType.DATASET,
            )]
            for ag in agents:
                for ot in others:
                    rel_type = "calls" if ot.asset_type == AssetType.API else "reads_from" if ot.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET) else "connects_to" if ot.asset_type == AssetType.MCP else "uses"
                    report.add_relationship(AssetRelationship(ag, ot, rel_type))

            # API endpoint -> Agent/Model in same file
            apis = [a for a in assets if a.asset_type == AssetType.API]
            for api in apis:
                for ag in agents:
                    report.add_relationship(AssetRelationship(api, ag, "exposes"))

            # Tool -> API/KB/Infra in same file
            tools = [a for a in assets if a.asset_type == AssetType.TOOL]
            for tl in tools:
                for ot in assets:
                    if ot.asset_type == AssetType.API:
                        report.add_relationship(AssetRelationship(tl, ot, "calls"))
                    elif ot.asset_type == AssetType.KNOWLEDGE_BASE:
                        report.add_relationship(AssetRelationship(tl, ot, "reads_from"))

        # 2. Directory-module proximity & cross-file naming heuristics
        self._detect_cross_file_relationships(report)

    def _detect_file_relationships(self, report: InventoryReport, content: str, assets: List[Asset]) -> None:
        for source_asset in assets:
            patterns = self.RELATIONSHIP_PATTERNS.get(source_asset.asset_type, [])
            for regex, target_type, rel_type in patterns:
                matches = regex.findall(content)
                for match in matches:
                    target_name = match if isinstance(match, str) else (match[0] if match else "")
                    target_name = target_name.strip()
                    if not target_name:
                        continue
                    target_asset = self._find_asset_by_name(report, target_name, target_type)
                    if target_asset and target_asset != source_asset:
                        report.add_relationship(AssetRelationship(source_asset, target_asset, rel_type))

    def _detect_cross_file_relationships(self, report: InventoryReport) -> None:
        agents = report.get_assets_by_type(AssetType.AGENT)
        models = report.get_assets_by_type(AssetType.MODEL)
        prompts = report.get_assets_by_type(AssetType.PROMPT)
        kbs = report.get_assets_by_type(AssetType.KNOWLEDGE_BASE)
        apis = report.get_assets_by_type(AssetType.API)
        tools = report.get_assets_by_type(AssetType.TOOL)
        mcps = report.get_assets_by_type(AssetType.MCP)
        datasets = report.get_assets_by_type(AssetType.DATASET)

        # Link assets sharing the same top-level module directory (e.g., core/agent/...)
        for agent in agents:
            ag_dir = str(Path(agent.source_file).parent).split("\\")[0].split("/")[0]
            ag_l = agent.name.lower()

            for m in models:
                if m.name.lower() in ag_l or ag_l in m.name.lower():
                    report.add_relationship(AssetRelationship(agent, m, "uses"))
            for p in prompts:
                if p.name.lower() in ag_l or "prompt" in ag_l or Path(p.source_file).parent == Path(agent.source_file).parent:
                    report.add_relationship(AssetRelationship(agent, p, "uses"))
            for kb in kbs:
                if kb.name.lower() in ag_l or "knowledge" in ag_l or "rag" in ag_l or Path(kb.source_file).parent == Path(agent.source_file).parent:
                    report.add_relationship(AssetRelationship(agent, kb, "reads_from"))
            for tl in tools:
                if tl.name.lower() in ag_l or "tool" in ag_l or Path(tl.source_file).parent == Path(agent.source_file).parent:
                    report.add_relationship(AssetRelationship(agent, tl, "uses"))
            for mc in mcps:
                if "mcp" in ag_l or str(Path(mc.source_file).parent).startswith(ag_dir):
                    report.add_relationship(AssetRelationship(agent, mc, "connects_to"))
            for ds in datasets:
                if ds.name.lower() in ag_l or "data" in ag_l or Path(ds.source_file).parent == Path(agent.source_file).parent:
                    report.add_relationship(AssetRelationship(agent, ds, "reads_from"))
            for api in apis:
                if api.name.lower() in ag_l or "chat" in api.name.lower() or "workflow" in api.name.lower() or "agent" in api.name.lower():
                    report.add_relationship(AssetRelationship(api, agent, "exposes"))

    def _find_asset_by_name(self, report: InventoryReport, name: str, asset_type: AssetType) -> Optional[Asset]:
        candidates = report.get_assets_by_type(asset_type)
        name_lower = name.lower()
        for asset in candidates:
            if asset.name.lower() == name_lower or name_lower in asset.name.lower():
                return asset
        return None

    def _compute_data_lineage(self, report: InventoryReport) -> None:
        asset_by_id = {asset.asset_id: asset for asset in report.all_assets()}
        agent_dependencies: Dict[str, List[str]] = {}
        kb_dataset_consumers: Dict[str, List[str]] = {}

        for rel in report.relationships:
            source_id = rel.source_asset.asset_id
            target_id = rel.target_asset.asset_id
            if rel.source_asset.asset_type == AssetType.AGENT:
                agent_dependencies.setdefault(source_id, [])
                if target_id not in agent_dependencies[source_id]:
                    agent_dependencies[source_id].append(target_id)
            if rel.target_asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
                kb_dataset_consumers.setdefault(target_id, [])
                if source_id not in kb_dataset_consumers[target_id]:
                    kb_dataset_consumers[target_id].append(source_id)

        for asset in report.all_assets():
            aid = asset.asset_id
            if asset.asset_type == AssetType.AGENT:
                deps = agent_dependencies.get(aid, [])
                asset.dependencies = deps
                asset.data_sources = [
                    dep_id for dep_id in deps
                    if dep_id in asset_by_id and asset_by_id[dep_id].asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET)
                ]
            elif asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
                asset.consumed_by = kb_dataset_consumers.get(aid, [])
