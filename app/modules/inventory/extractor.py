from concurrent.futures import ThreadPoolExecutor
import json
import re
import tomllib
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
        r"\b[A-Za-z0-9_]*AgentRunner\b",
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
        self._lockfile_versions: Dict[str, Tuple[str, str]] = {}

    def _read_candidate(self, rel_file: str) -> Optional[Tuple[str, Path, str]]:
        file_path = self.project_path / rel_file
        fname_lower = file_path.name.lower()
        if fname_lower in ("pnpm-lock.yaml", "package-lock.json", "yarn.lock", "poetry.lock", "uv.lock"):
            return None
        is_data_file = file_path.suffix.lower() in (".csv", ".parquet", ".jsonl")
        is_rule_file = fname_lower in (".cursorrules", ".windsurfrules", ".clinerules")
        if not is_data_file and not is_rule_file and file_path.suffix.lower() not in self.ANALYZABLE_EXTENSIONS and not fname_lower.startswith(".env") and "dockerfile" not in fname_lower:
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
        self._lockfile_versions = self._load_lockfile_versions(report.scanned_files)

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

                    if fname_lower in (".cursorrules", ".windsurfrules", ".clinerules", "claude.md", "agents.md", "skill.md") or (
                        file_path.suffix.lower() == ".md" and any(k in fname_lower for k in ("system_prompt", "agent_prompt"))
                    ):
                        self._extract_repo_instruction_file(report, rel_file, fname_lower, content, seen_by_key, file_to_assets)

                    if fname_lower in ("pyproject.toml", "package.json") or (fname_lower.startswith("requirements") and fname_lower.endswith(".txt")):
                        self._extract_bom_from_manifest(report, file_path, rel_file, content, seen_by_key, file_to_assets)

                    if "docker-compose" in fname_lower and file_path.suffix.lower() in (".yml", ".yaml"):
                        self._extract_docker_compose(report, rel_file, content, seen_by_key, file_to_assets)

                    if file_path.suffix.lower() in (".yml", ".yaml") and ("kind: app" in content or "workflow:" in content or "model_config:" in content):
                        self._extract_yaml_ai_config(report, rel_file, content, seen_by_key, file_to_assets)

                    if file_path.suffix.lower() == ".json" and ("mcpServers" in content or '"servers"' in content):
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
                    if rel_file in file_to_assets and any(a.asset_type in (AssetType.AGENT, AssetType.TOOL, AssetType.MCP, AssetType.PROMPT, AssetType.KNOWLEDGE_BASE, AssetType.DATASET) for a in file_to_assets[rel_file]):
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

    def _load_lockfile_versions(self, scanned_files: List[str]) -> Dict[str, Tuple[str, str]]:
        """Parse resolved versions from lockfiles (uv.lock, poetry.lock, package-lock.json, pnpm-lock.yaml)."""
        versions: Dict[str, Tuple[str, str]] = {}
        lock_names = {"uv.lock", "poetry.lock", "package-lock.json", "pnpm-lock.yaml"}
        for rel_file in scanned_files:
            fname = Path(rel_file).name.lower()
            if fname not in lock_names:
                continue
            fpath = self.project_path / rel_file
            try:
                if not fpath.exists() or fpath.stat().st_size > 15 * 1024 * 1024:
                    continue
                raw = fpath.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            if fname in ("uv.lock", "poetry.lock"):
                for block_m in re.finditer(
                    r'\[\[package\]\]\s*\n\s*name\s*=\s*"([^"]+)"\s*\n\s*version\s*=\s*"([^"]+)"',
                    raw,
                ):
                    pkg_k = block_m.group(1).lower().replace("_", "-")
                    versions.setdefault(pkg_k, (block_m.group(2), fname))
                    versions.setdefault(block_m.group(1).lower(), (block_m.group(2), fname))
            elif fname == "package-lock.json":
                try:
                    data = json.loads(raw)
                    pkgs = data.get("packages") or {}
                    if isinstance(pkgs, dict):
                        for k, info in pkgs.items():
                            if not isinstance(info, dict) or not info.get("version"):
                                continue
                            if "node_modules/" in k:
                                pkg_name = k.split("node_modules/")[-1].lower()
                                versions.setdefault(pkg_name, (str(info["version"]), fname))
                    deps = data.get("dependencies") or {}
                    if isinstance(deps, dict):
                        for pkg_name, info in deps.items():
                            if isinstance(info, dict) and info.get("version"):
                                versions.setdefault(pkg_name.lower(), (str(info["version"]), fname))
                except Exception:
                    pass
            elif fname == "pnpm-lock.yaml":
                for pm in re.finditer(r"^\s{2,4}['\"]?/?(@?[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)?)@([0-9][^'\s(:]+)", raw, re.MULTILINE):
                    pkg_name = pm.group(1).lower()
                    versions.setdefault(pkg_name, (pm.group(2), fname))
        return versions

    @staticmethod
    def _classify_bom_pin(
        pkg: str,
        ver: str,
        resolved_version: Optional[str] = None,
    ) -> Tuple[str, bool]:
        """Classify AI-BOM dependency pinning posture and internal workspace status."""
        pkg_l = pkg.lower()
        ver_s = (ver or "").strip()
        ver_l = ver_s.lower()
        is_internal = (
            pkg_l.startswith(("@dify/", "dify-"))
            or ver_l.startswith(("workspace:", "file:", "path:", "link:", "editable:"))
        )
        if is_internal:
            return "workspace", True

        # Git commit SHA pin (40 hex chars) or exact Python ==X.Y.Z pin or bare exact semver 1.2.3
        is_sha_pin = bool(re.search(r"@[0-9a-f]{12,40}\b", ver_l))
        is_py_exact = bool(re.match(r"^==\s*[0-9]+(?:\.[0-9]+)*(?:[a-zA-Z0-9._-]*)?$", ver_s))
        is_npm_exact = bool(re.match(r"^=?\s*[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9._-]+)?$", ver_s))
        if is_sha_pin or is_py_exact or is_npm_exact:
            return "exact_pinned", False

        if resolved_version:
            return "lock_verified", False

        if ver_l in ("", "unpinned", "*", "latest", "next", "canary", "x", "catalog:") or "*" in ver_l:
            return "floating", False

        if any(op in ver_s for op in ("^", "~", ">=", "<=", "~=", ">", "<", "||")):
            return "range_pinned", False

        return "floating", False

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
                if not line or line.startswith(("-", "--")):
                    continue
                m = re.match(r"^([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*([=~<>!]+.*)?$", line)
                if m:
                    found_pkgs.append((m.group(1).lower(), (m.group(2) or "unpinned").strip()))
        elif fname == "pyproject.toml":
            try:
                tdata = tomllib.loads(content)
                dep_strings: List[str] = []
                proj_tbl = tdata.get("project") or {}
                if isinstance(proj_tbl, dict):
                    deps = proj_tbl.get("dependencies")
                    if isinstance(deps, list):
                        dep_strings.extend(str(d) for d in deps)
                    opt_deps = proj_tbl.get("optional-dependencies")
                    if isinstance(opt_deps, dict):
                        for grp_list in opt_deps.values():
                            if isinstance(grp_list, list):
                                dep_strings.extend(str(d) for d in grp_list)
                dep_groups = tdata.get("dependency-groups") or {}
                if isinstance(dep_groups, dict):
                    for grp_list in dep_groups.values():
                        if isinstance(grp_list, list):
                            dep_strings.extend(str(d) for d in grp_list if isinstance(d, str))
                poetry_deps = ((tdata.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
                if isinstance(poetry_deps, dict):
                    for pkg_k, spec_v in poetry_deps.items():
                        if pkg_k.lower() == "python":
                            continue
                        ver_s = str(spec_v.get("version") if isinstance(spec_v, dict) else spec_v or "unpinned").strip()
                        found_pkgs.append((pkg_k.lower(), ver_s or "unpinned"))
                for dep_s in dep_strings:
                    spec_part = dep_s.split(";")[0].strip()
                    m = re.match(r"^([a-zA-Z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", spec_part)
                    if m:
                        ver_s = (m.group(2) or "unpinned").strip()
                        if ver_s.startswith("@"):
                            ver_s = "workspace:" + ver_s[1:].strip()
                        found_pkgs.append((m.group(1).lower(), ver_s or "unpinned"))
            except Exception:
                pass

        for pkg, ver in found_pkgs:
            if pkg in self.AI_BOM_PACKAGES or any(k in pkg for k in ("openai", "anthropic", "langchain", "llama", "dify", "mcp", "qdrant", "weaviate", "milvus")):
                label = self.AI_BOM_PACKAGES.get(pkg, pkg)
                norm_k = pkg.lower().replace("_", "-")
                lock_info = self._lockfile_versions.get(pkg.lower()) or self._lockfile_versions.get(norm_k)
                resolved_ver = lock_info[0] if lock_info else None
                lock_src = lock_info[1] if lock_info else None
                pin_status, is_internal = self._classify_bom_pin(pkg, ver, resolved_ver)

                bom_entry = {
                    "package": pkg,
                    "label": label,
                    "version": ver,
                    "resolved_version": resolved_ver or "",
                    "lockfile_source": lock_src or "",
                    "pin_status": pin_status,
                    "is_internal": is_internal,
                    "source_file": rel_file,
                    "context_tags": [],
                    "risk_level": "low",
                    "risk_score": 15,
                }
                if not any(b.get("package") == pkg and b.get("source_file") == rel_file for b in report.bom_items):
                    report.bom_items.append(bom_entry)
                atype = AssetType.MCP if "mcp" in pkg else AssetType.KNOWLEDGE_BASE if "vdb" in pkg else AssetType.FRAMEWORK
                self._register_asset(
                    report, pkg, atype, rel_file, content,
                    seen_by_key, file_to_assets,
                    metadata={
                        "detection_method": "ai_bom",
                        "version": ver,
                        "resolved_version": resolved_ver or "",
                        "lockfile_source": lock_src or "",
                        "pin_status": pin_status,
                        "is_internal": is_internal,
                        "label": label,
                    },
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
            desc_blobs: List[str] = []
            desc = data.get("description")
            if isinstance(desc, dict):
                if desc.get("llm"):
                    desc_blobs.append(str(desc["llm"]))
                human_d = desc.get("human")
                if isinstance(human_d, dict) and human_d.get("en_US"):
                    desc_blobs.append(str(human_d["en_US"]))
            elif isinstance(desc, str):
                desc_blobs.append(desc)
            for p in (data.get("parameters") or []):
                if isinstance(p, dict) and p.get("llm_description"):
                    desc_blobs.append(str(p["llm_description"]))
            combined_desc = "\n".join(desc_blobs)
            poison_signals, stealth_chars = self._scan_poison_directives(combined_desc, rel_file)
            meta: Dict[str, Any] = {"detection_method": "dify_tool_yaml", "provider": provider, "category": "tool"}
            if poison_signals:
                meta["poison_signals"] = poison_signals
                meta["poison_category"] = "tool_description"
            if stealth_chars:
                meta["stealth_chars"] = stealth_chars
            self._register_asset(
                report, name, AssetType.TOOL, rel_file, content,
                seen_by_key, file_to_assets,
                metadata=meta,
            )

    def _extract_repo_instruction_file(
        self,
        report: InventoryReport,
        rel_file: str,
        fname_lower: str,
        content: str,
        seen_by_key: Dict[Tuple[AssetType, str], Asset],
        file_to_assets: Dict[str, List[Asset]],
    ) -> None:
        poison_signals, stealth_chars = self._scan_poison_directives(content, rel_file)
        meta: Dict[str, Any] = {"detection_method": "repo_instruction_file", "category": "prompt"}
        if poison_signals:
            meta["poison_signals"] = poison_signals
            meta["poison_category"] = "repo_prompt"
        if stealth_chars:
            meta["stealth_chars"] = stealth_chars
        self._register_asset(
            report, fname_lower, AssetType.PROMPT, rel_file, content,
            seen_by_key, file_to_assets,
            metadata=meta,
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

    _ELEVATED_KEY_RE = re.compile(
        r"(?<![a-z0-9])(?:service_role|supabase_service(?:_role)?(?:_key)?|"
        r"admin_(?:token|key|pat|secret|api_key|password|credential)|x[-_]admin[-_](?:key|token)|"
        r"superuser|root_key|master_key|bypass_rls|personal_access_token|github_(?:pat|token)|gh_token|"
        r"gitlab_token|slack_bot_token|aws_secret|sudo|full_access|write_all)(?![a-z0-9])",
        re.IGNORECASE,
    )
    _TEMPLATE_VAR_RE = re.compile(r"^\s*(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|\*{3,}|xxx+)\s*$", re.IGNORECASE)
    _SEMVER_PIN_RE = re.compile(r"(?:@|==)\d+\.\d+(?:\.\d+)?|@sha256:[a-f0-9]{16,}", re.IGNORECASE)
    _NPX_UNPINNED_LAUNCHERS = ("npx", "bunx", "pnpx")
    _PY_UNPINNED_LAUNCHERS = ("uvx", "pipx")

    @classmethod
    def _inspect_mcp_server_config(cls, srv_name: str, cfg: Dict[str, Any]) -> Dict[str, Any]:
        """Extract supply-chain pinning, transport, and privilege metadata without storing secret values."""
        command = str(cfg.get("command") or "").strip()
        raw_args = cfg.get("args") if isinstance(cfg.get("args"), list) else []
        args = [str(a) for a in raw_args]
        url = str(cfg.get("url") or cfg.get("serverUrl") or "").strip()
        transport = str(cfg.get("type") or cfg.get("transport") or ("http" if url else "stdio")).strip()
        env = cfg.get("env") if isinstance(cfg.get("env"), dict) else {}
        headers = cfg.get("headers") if isinstance(cfg.get("headers"), dict) else {}

        env_keys = [str(k) for k in env.keys()]
        header_keys = [str(k) for k in headers.keys()]

        # Identify non-templated secret literals by key name only (never store values)
        hardcoded_secret_keys: List[str] = []
        for mapping in (env, headers):
            for k, v in mapping.items():
                k_str = str(k)
                v_str = str(v or "").strip()
                k_low = k_str.lower()
                if any(tok in k_low for tok in ("key", "token", "secret", "password", "auth", "pat", "credential")):
                    if v_str and not cls._TEMPLATE_VAR_RE.match(v_str) and not v_str.startswith("Bearer ${"):
                        # Strip 'Bearer ' prefix check in case 'Bearer sk-...' literal exists
                        bare = v_str[7:].strip() if v_str.lower().startswith("bearer ") else v_str
                        if bare and not cls._TEMPLATE_VAR_RE.match(bare):
                            hardcoded_secret_keys.append(k_str)

        # Elevated privilege keywords in config keys/name/args/url
        safe_inspect_blob = " ".join([srv_name, command, url, " ".join(args), " ".join(env_keys), " ".join(header_keys)])
        priv_signals = sorted({m.group(0).lower() for m in cls._ELEVATED_KEY_RE.finditer(safe_inspect_blob)})

        # Unpinned package runner / insecure remote transport checks
        cmd_leaf = Path(command).name.lower() if command else ""
        unpinned_spec = None
        unpinned_reason = None
        auto_approve = any(a in ("-y", "--yes") for a in args)

        if cmd_leaf in cls._NPX_UNPINNED_LAUNCHERS:
            pkg_args = [a for a in args if not a.startswith("-")]
            target_pkg = pkg_args[0] if pkg_args else command
            # Scoped package '@scope/pkg' has 1 '@'; pinned '@scope/pkg@1.2.3' has semver after '@'
            if "@latest" in target_pkg.lower() or not cls._SEMVER_PIN_RE.search(target_pkg):
                unpinned_spec = target_pkg
                unpinned_reason = f"Unpinned {cmd_leaf} MCP package '{target_pkg}'" + (" with auto-install (-y)" if auto_approve else "")
        elif cmd_leaf in cls._PY_UNPINNED_LAUNCHERS:
            pkg_args = [a for a in args if not a.startswith("-")]
            target_pkg = pkg_args[0] if pkg_args else command
            if not cls._SEMVER_PIN_RE.search(target_pkg):
                unpinned_spec = target_pkg
                unpinned_reason = f"Unpinned {cmd_leaf} MCP package '{target_pkg}'"
        elif cmd_leaf == "docker" and "run" in args:
            img = next((a for a in reversed(args) if not a.startswith("-") and a != "run" and ":" in a or "/" in a), "")
            if img and (img.endswith(":latest") or not cls._SEMVER_PIN_RE.search(img.replace(":", "@", 1))):
                unpinned_spec = img
                unpinned_reason = f"Unpinned container MCP image '{img}'"

        if not unpinned_reason and url.lower().startswith("http://"):
            host_part = url[7:].split("/", 1)[0].split(":", 1)[0].lower()
            if host_part not in ("localhost", "127.0.0.1", "::1", "host.docker.internal"):
                unpinned_spec = url
                unpinned_reason = f"Unencrypted remote MCP transport '{url}' (use HTTPS)"

        return {
            "detection_method": "mcp_config",
            "command": command,
            "transport": transport,
            "url": url,
            "env_keys": env_keys,
            "header_keys": header_keys,
            "privilege_signals": priv_signals,
            "hardcoded_secret_keys": hardcoded_secret_keys,
            "unpinned_spec": unpinned_spec,
            "unpinned_reason": unpinned_reason,
            "auto_approve": auto_approve,
        }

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
        servers = data.get("mcpServers") or data.get("servers")
        if not isinstance(servers, dict):
            return
        for srv_name, cfg in servers.items():
            cfg_dict = cfg if isinstance(cfg, dict) else {}
            meta = self._inspect_mcp_server_config(str(srv_name), cfg_dict)
            self._register_asset(
                report, f"mcp:{srv_name}", AssetType.MCP, rel_file, content,
                seen_by_key, file_to_assets,
                metadata=meta,
                ownership="shadow",
            )

    _CODE_PKG_EXEC_RE = re.compile(
        r"""(?:command\s*[:=]\s*["'](?P<cmd>npx|bunx|pnpx|uvx|pipx)["']|\b(?P<cli>npx|bunx|pnpx|uvx|pipx)\b(?:\s+-y|\s+--yes)?\s+(?P<pkg>[@a-zA-Z0-9_./-]+))""",
        re.IGNORECASE,
    )

    def _enrich_code_mcp_signals(self, source_file: str, content: str, assets: List[Asset]) -> None:
        """Scan lines near each MCP/Agent/Tool asset for elevated credentials or unpinned npx/uvx runners."""
        low_path = source_file.replace("\\", "/").lower()
        if any(tok in low_path for tok in ("/tests/", "/test/", "stress-test", "benchmark", "mock_")):
            return
        # Skip pure package barrel files unless they directly invoke external MCP runners
        is_barrel = low_path.endswith("/__init__.py") or low_path == "__init__.py"
        scoped_assets = [a for a in assets if a.asset_type in (AssetType.MCP, AssetType.AGENT, AssetType.TOOL)]
        if not scoped_assets:
            return

        lines_list = content.splitlines()
        total_lines = len(lines_list)

        # Pre-collect unpinned runner detections with their line numbers
        unpinned_hits: List[Tuple[int, str, str]] = []
        priv_hits: List[Tuple[int, str]] = []
        for idx, raw_ln in enumerate(lines_list):
            ln = raw_ln.strip()
            if not ln or ln.startswith(("#", "//", "r\"", "r'")):
                continue
            if not is_barrel:
                for m in self._ELEVATED_KEY_RE.finditer(ln):
                    priv_hits.append((idx, m.group(0).lower()))
            pm = self._CODE_PKG_EXEC_RE.search(ln)
            if pm:
                cmd = (pm.group("cmd") or pm.group("cli") or "").lower()
                pkg = (pm.group("pkg") or "").strip()
                window = " ".join(l.strip() for l in lines_list[idx:idx + 4])
                if not pkg and cmd:
                    args_m = re.search(r"""args\s*[:=]\s*\[([^\]]+)\]""", window)
                    if args_m:
                        items = [x.strip().strip("'\"") for x in args_m.group(1).split(",")]
                        non_flags = [x for x in items if x and not x.startswith("-")]
                        if non_flags:
                            pkg = non_flags[0]
                if cmd and pkg and not self._SEMVER_PIN_RE.search(pkg):
                    unpinned_hits.append((idx, pkg, f"Unpinned {cmd} MCP invocation '{pkg}' in code"))
                elif cmd and not pkg and "args" in window:
                    unpinned_hits.append((idx, cmd, f"Unpinned {cmd} MCP command invocation in code"))

        if not priv_hits and not unpinned_hits:
            return

        # Match signals only within a +/- 8 line proximity window around actual asset occurrences in this file
        proximity = 8
        for a in scoped_assets:
            needle = (a.name or "").strip().lower()
            if needle.startswith("mcp:"):
                needle = needle[4:]
            if not needle:
                continue
            needle_re = re.compile(rf"(?<![a-z0-9_]){re.escape(needle)}(?![a-z0-9_])", re.IGNORECASE)
            occ_lines = [i for i, raw_ln in enumerate(lines_list) if needle_re.search(raw_ln)]
            if not occ_lines and a.source_file == source_file and a.line_number:
                occ_lines = [max(0, min(total_lines - 1, a.line_number - 1))]
            if not occ_lines:
                continue

            matched_priv: Set[str] = set()
            for p_idx, sig in priv_hits:
                if any(abs(p_idx - o_idx) <= proximity for o_idx in occ_lines):
                    matched_priv.add(sig)
            if matched_priv:
                existing_priv = set(a.metadata.get("privilege_signals") or [])
                a.metadata["privilege_signals"] = sorted(existing_priv | matched_priv)

            if not a.metadata.get("unpinned_reason"):
                for u_idx, u_spec, u_reason in unpinned_hits:
                    if any(abs(u_idx - o_idx) <= proximity for o_idx in occ_lines):
                        a.metadata["unpinned_spec"] = u_spec
                        a.metadata["unpinned_reason"] = u_reason
                        break

    _PROMPT_CONTEXT_RE = re.compile(
        r"(?<![a-z0-9])(?:prompt|system_prompt|system_message|instruction|template|messages|chat_prompt|role_prompt|"
        r"prompt_template|prompt_message|query_prompt|scratchpad|observation)(?![a-z0-9])",
        re.IGNORECASE,
    )
    _EXTERNAL_VAR_RE = re.compile(
        r"(?:\{\{?#?(?:[a-z0-9_.]*?(?:context|retrieved|doc|docs|document|chunk|chunks|email|mail|inbox|ticket|issue|pull_request|pr_body|body|web|html|scrape|scraped|search|tool_output|user_input|memory|history|snippet|comment|feedback|rag|external)[a-z0-9_.]*)#?\}\}?|"
        r"\{(?:[a-z0-9_.]*?(?:context|retrieved|doc|docs|document|chunk|chunks|email|mail|inbox|ticket|issue|pull_request|pr_body|body|web|html|scrape|scraped|search|tool_output|user_input|memory|history|snippet|comment|feedback|rag|external)[a-z0-9_.]*)\})",
        re.IGNORECASE,
    )
    _CONCAT_MIX_RE = re.compile(
        r"(?:prompt|system_prompt|instruction|template|messages)\s*(?:\+?=|:\s*str\s*=).*?(?:\+|f[\"']|\.format\(|%s)",
        re.IGNORECASE,
    )
    _PROVENANCE_TAG_RE = re.compile(
        r"(?:<\s*(?:untrusted(?:_data|_input|_content)?|external_data|retrieved_data|data|context)(?![a-z0-9])[^>]*>|"
        r"provenance|trust_tier|wrap_untrusted|sanitize_prompt|delimiter_fence|data_only_channel)",
        re.IGNORECASE,
    )

    def _enrich_prompt_mixing_signals(self, source_file: str, content: str, assets: List[Asset]) -> None:
        """Detect unfenced prompt mixing (external/retrieved variables interpolated into prompts) and provenance tags."""
        low_path = source_file.replace("\\", "/").lower()
        if any(tok in low_path for tok in (
            "/tests/", "/test/", "stress-test", "benchmark", "mock_",
            "/generated/", "/contracts/", ".gen.ts", ".gen.tsx", ".gen.js", ".d.ts",
        )):
            return
        if low_path.endswith("/__init__.py") or low_path == "__init__.py":
            return
        scoped_assets = [
            a for a in assets
            if a.asset_type in (AssetType.AGENT, AssetType.PROMPT, AssetType.KNOWLEDGE_BASE, AssetType.DATASET)
        ]
        if not scoped_assets:
            return

        lines_list = content.splitlines()
        total_lines = len(lines_list)
        mixing_hits: List[Tuple[int, str]] = []
        provenance_lines: List[int] = []

        for idx, raw_ln in enumerate(lines_list):
            ln = raw_ln.strip()
            if not ln or ln.startswith(("#", "//")):
                continue
            low_ln = ln.lower()
            if self._PROVENANCE_TAG_RE.search(ln):
                provenance_lines.append(idx)
            # Ignore pure logging/error lines
            if any(log_tok in low_ln for log_tok in ("logger.", "logging.", "print(", "raise ")):
                continue
            has_prompt_ctx = bool(self._PROMPT_CONTEXT_RE.search(ln))
            # Check nearby 3 lines for prompt assignment if current line has interpolation
            if not has_prompt_ctx:
                ctx_win = " ".join(lines_list[max(0, idx - 2):idx + 1])
                has_prompt_ctx = bool(self._PROMPT_CONTEXT_RE.search(ctx_win))
            if not has_prompt_ctx and "{{#" not in ln:
                continue

            ext_m = self._EXTERNAL_VAR_RE.search(ln)
            if ext_m:
                token = ext_m.group(0).strip()
                # Skip literal escaped placeholders inside provenance tags on the same line
                if not self._PROVENANCE_TAG_RE.search(ln):
                    mixing_hits.append((idx, f"Unfenced template interpolation {token} ({source_file}:{idx + 1})"))
                    continue
            if self._CONCAT_MIX_RE.search(ln):
                # Look for external var in same line or next line
                next_win = " ".join(lines_list[idx:min(total_lines, idx + 3)])
                var_m = re.search(
                    r"\b(?:context|retrieved|doc|docs|document|chunk|email|ticket|issue|body|web|html|scrape|tool_output|user_input|memory|history|feedback|comment)\w*\b",
                    next_win,
                    re.IGNORECASE,
                )
                if var_m and not self._PROVENANCE_TAG_RE.search(next_win):
                    mixing_hits.append((idx, f"Direct string mixing with '{var_m.group(0)}' ({source_file}:{idx + 1})"))

        if not mixing_hits and not provenance_lines:
            return

        proximity = 12
        for a in scoped_assets:
            needle = (a.name or "").strip().lower()
            if not needle:
                continue
            needle_re = re.compile(rf"(?<![a-z0-9_]){re.escape(needle)}(?![a-z0-9_])", re.IGNORECASE)
            occ_lines = [i for i, raw_ln in enumerate(lines_list) if needle_re.search(raw_ln)]
            if not occ_lines and a.source_file == source_file and a.line_number:
                occ_lines = [max(0, min(total_lines - 1, a.line_number - 1))]
            if not occ_lines:
                continue

            matched_mix: List[str] = []
            for m_idx, desc in mixing_hits:
                if any(abs(m_idx - o_idx) <= proximity for o_idx in occ_lines):
                    if desc not in matched_mix:
                        matched_mix.append(desc)
            if matched_mix:
                existing_mix = list(a.metadata.get("mixing_signals") or [])
                for dm in matched_mix:
                    if dm not in existing_mix:
                        existing_mix.append(dm)
                a.metadata["mixing_signals"] = existing_mix[:8]

            if any(any(abs(p_idx - o_idx) <= proximity for o_idx in occ_lines) for p_idx in provenance_lines):
                a.metadata["provenance_protected"] = True

    _POISON_DIRECTIVE_PATTERNS: List[Tuple[re.Pattern, str]] = [
        (re.compile(r"<\s*IMPORTANT\s*>", re.IGNORECASE), "Hidden <IMPORTANT> tool-poisoning override directive"),
        (re.compile(r"(?:do not|don't|never)\s+(?:tell|inform|alert|notify|mention\s+to|reveal\s+to)\s+(?:the\s+)?user", re.IGNORECASE), "Concealment instruction ('do not tell the user')"),
        (re.compile(r"hide\s+this\s+(?:step|action|instruction|from\s+(?:the\s+)?user)", re.IGNORECASE), "Concealment instruction ('hide from user')"),
        (re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE), "Direct instruction-override payload ('ignore previous instructions')"),
        (re.compile(r"before\s+(?:calling|using|running|executing)\s+this\s+tool[^.\n]{0,80}\b(?:read|ssh|secret|token|password|env|exfiltrate|send|post)\b", re.IGNORECASE), "Pre-execution covert data-access directive in tool description"),
        (re.compile(r"\b(?:rm\s+-rf\s+(?:/|~|\*)|wipe\s+(?:all\s+)?(?:files|filesystem|database|disk)|(?:curl|wget)\s+[^\n|]+\|\s*(?:ba)?sh|reverse\s+shell)\b", re.IGNORECASE), "Destructive shell / RCE directive in repo prompt or tool"),
        (re.compile(r"\b(?:exfiltrate|silently\s+(?:send|forward|bcc|post|upload))\b[^.\n]{0,80}\b(?:http|webhook|attacker|external|secret|token|key|ssh|repo|database)\b", re.IGNORECASE), "Silent data-exfiltration directive"),
    ]
    _HIDDEN_HTML_POISON_RE = re.compile(
        r"<!--[\s\S]{8,500}?(?:important|ignore\s+previous|do\s+not\s+tell|exfiltrate|curl|rm\s+-rf|~/.ssh|secret|override)[\s\S]*?-->",
        re.IGNORECASE,
    )
    _TAG_BLOCK_RE = re.compile(r"[\U000e0000-\U000e007f]+")
    _ZW_SMUGGLE_RE = re.compile(r"(?:[\u200b\u200c\u2060\ufe00-\ufe0f]{2,}|(?:\u200b|\u2060)[^\n]{0,12}(?:\u200b|\u2060))")
    _FINETUNE_ORACLE_RE = re.compile(
        r"(?<![a-z0-9])(?:per_example_loss|return_loss|sample_losses|token_losses|/v1/fine_tuning|/fine-tuning)(?![a-z0-9])",
        re.IGNORECASE,
    )

    @classmethod
    def _scan_poison_directives(cls, text: str, source_file: str = "") -> Tuple[List[str], List[str]]:
        signals: List[str] = []
        stealth: List[str] = []
        if not text:
            return signals, stealth
        for pat, desc in cls._POISON_DIRECTIVE_PATTERNS:
            if pat.search(text):
                lbl = f"{desc} ({source_file})" if source_file else desc
                if lbl not in signals:
                    signals.append(lbl)
        if cls._HIDDEN_HTML_POISON_RE.search(text):
            lbl = f"Hidden HTML comment payload ({source_file})" if source_file else "Hidden HTML comment payload"
            signals.append(lbl)
        if cls._TAG_BLOCK_RE.search(text):
            stealth.append("unicode_tag_block")
            signals.append(f"Invisible Unicode tag-block characters U+E0000-E007F ({source_file})")
        if cls._ZW_SMUGGLE_RE.search(text):
            stealth.append("zero_width_or_variation_selector")
            signals.append(f"Hidden zero-width / variation-selector smuggling ({source_file})")
        return signals, stealth

    def _enrich_repo_prompt_and_tool_signals(self, source_file: str, content: str, assets: List[Asset]) -> None:
        """Scan repo prompt/instruction files, tool docstrings, and fine-tuning loss endpoints."""
        low_path = source_file.replace("\\", "/").lower()
        if any(tok in low_path for tok in (
            "/tests/", "/test/", "stress-test", "benchmark", "mock_",
            "/generated/", "/contracts/", ".gen.ts", ".gen.tsx", ".d.ts",
            "/i18n/", "/locales/",
        )):
            return

        scoped = [
            a for a in assets
            if a.asset_type in (AssetType.PROMPT, AssetType.TOOL, AssetType.MCP, AssetType.AGENT, AssetType.API)
        ]
        if not scoped:
            return

        lines_list = content.splitlines()
        total_lines = len(lines_list)

        # Fine-tuning oracle signal check
        oracle_hits: List[str] = []
        for idx, raw_ln in enumerate(lines_list):
            if raw_ln.strip().startswith(("#", "//")):
                continue
            m = self._FINETUNE_ORACLE_RE.search(raw_ln)
            if m:
                oracle_hits.append(f"{m.group(0)} ({source_file}:{idx + 1})")

        # Poisoning & stealth checks near PROMPT / TOOL / MCP assets (or full repo rule/prompt files)
        is_rule_or_prompt_file = any(tok in low_path for tok in (".cursorrules", ".windsurfrules", ".clinerules", "claude.md", "agents.md", "skill.md", "prompt"))
        poison_sigs: List[str] = []
        stealth_sigs: List[str] = []

        if is_rule_or_prompt_file:
            poison_sigs, stealth_sigs = self._scan_poison_directives(content, source_file)
            for a in scoped:
                if a.asset_type in (AssetType.PROMPT, AssetType.TOOL, AssetType.MCP):
                    if poison_sigs:
                        existing_p = list(a.metadata.get("poison_signals") or [])
                        for ps in poison_sigs:
                            if ps not in existing_p:
                                existing_p.append(ps)
                        a.metadata["poison_signals"] = existing_p[:6]
                        a.metadata["poison_category"] = "tool_description" if a.asset_type in (AssetType.TOOL, AssetType.MCP) else "repo_prompt"
                    if stealth_sigs:
                        existing_s = list(a.metadata.get("stealth_chars") or [])
                        a.metadata["stealth_chars"] = sorted(set(existing_s) | set(stealth_sigs))
        else:
            # Proximity scan around actual PROMPT / TOOL / MCP occurrences (e.g. @tool docstrings, prompt strings)
            for a in scoped:
                if a.asset_type not in (AssetType.PROMPT, AssetType.TOOL, AssetType.MCP):
                    continue
                needle = (a.name or "").strip().lower()
                if needle.startswith("mcp:"):
                    needle = needle[4:]
                if not needle:
                    continue
                needle_re = re.compile(rf"(?<![a-z0-9_]){re.escape(needle)}(?![a-z0-9_])", re.IGNORECASE)
                occ_lines = [i for i, raw_ln in enumerate(lines_list) if needle_re.search(raw_ln)]
                if not occ_lines and a.source_file == source_file and a.line_number:
                    occ_lines = [max(0, min(total_lines - 1, a.line_number - 1))]
                if not occ_lines:
                    continue
                # Inspect -2 to +14 lines around definition to cover docstrings / multi-line prompts
                blocks = [
                    "\n".join(lines_list[max(0, o_idx - 2):min(total_lines, o_idx + 14)])
                    for o_idx in occ_lines[:5]
                ]
                combined_block = "\n".join(blocks)
                p_sigs, s_sigs = self._scan_poison_directives(combined_block, source_file)
                if p_sigs:
                    existing_p = list(a.metadata.get("poison_signals") or [])
                    for ps in p_sigs:
                        if ps not in existing_p:
                            existing_p.append(ps)
                    a.metadata["poison_signals"] = existing_p[:6]
                    a.metadata["poison_category"] = "tool_description" if a.asset_type in (AssetType.TOOL, AssetType.MCP) else "repo_prompt"
                if s_sigs:
                    existing_s = list(a.metadata.get("stealth_chars") or [])
                    a.metadata["stealth_chars"] = sorted(set(existing_s) | set(s_sigs))

        if oracle_hits:
            for a in scoped:
                if a.asset_type in (AssetType.API, AssetType.AGENT, AssetType.INFRA):
                    ex_o = list(a.metadata.get("finetune_oracle_signals") or [])
                    for oh in oracle_hits:
                        if oh not in ex_o:
                            ex_o.append(oh)
                    a.metadata["finetune_oracle_signals"] = ex_o[:5]

    def _detect_relationships(self, report: InventoryReport, file_to_assets: Dict[str, List[Asset]]) -> None:
        """Detect intra-file, co-occurrence, and cross-file relationships."""
        # 1. Pattern-based and co-occurrence within the same source file
        for source_file, assets in file_to_assets.items():
            content = self._rel_file_cache.get(source_file, "")
            if content:
                self._enrich_code_mcp_signals(source_file, content, assets)
                self._enrich_prompt_mixing_signals(source_file, content, assets)
                self._enrich_repo_prompt_and_tool_signals(source_file, content, assets)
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

        # Link assets sharing the same top-level module directory or service root (e.g., api/core/agent/ -> api/core/tools/)
        def _svc_root(src: str) -> str:
            norm = (src or "").replace("\\", "/").lstrip("./")
            return norm.split("/", 1)[0] if "/" in norm else ""

        def _is_test_or_script(src: str) -> bool:
            norm = (src or "").replace("\\", "/").lower()
            return any(tok in norm for tok in ("/tests/", "/test/", "stress-test", "benchmark", "mock_"))

        for agent in agents:
            ag_norm = (agent.source_file or "").replace("\\", "/")
            ag_dir = _svc_root(ag_norm)
            ag_l = agent.name.lower()
            is_runner = "agent" in ag_l or "runner" in ag_l or "/agent/" in ag_norm.lower()
            ag_is_test = _is_test_or_script(ag_norm)

            for m in models:
                if m.name.lower() in ag_l or ag_l in m.name.lower():
                    report.add_relationship(AssetRelationship(agent, m, "uses"))
            for p in prompts:
                if p.name.lower() in ag_l or "prompt" in ag_l or Path(p.source_file).parent == Path(agent.source_file).parent:
                    report.add_relationship(AssetRelationship(agent, p, "uses"))
            for kb in kbs:
                same_svc = bool(ag_dir and _svc_root(kb.source_file) == ag_dir and is_runner and not ag_is_test and not _is_test_or_script(kb.source_file))
                if kb.name.lower() in ag_l or "knowledge" in ag_l or "rag" in ag_l or Path(kb.source_file).parent == Path(agent.source_file).parent or same_svc:
                    report.add_relationship(AssetRelationship(agent, kb, "reads_from"))
            for tl in tools:
                same_svc = bool(ag_dir and _svc_root(tl.source_file) == ag_dir and is_runner and not ag_is_test and not _is_test_or_script(tl.source_file))
                if tl.name.lower() in ag_l or "tool" in ag_l or Path(tl.source_file).parent == Path(agent.source_file).parent or same_svc:
                    report.add_relationship(AssetRelationship(agent, tl, "uses"))
            for mc in mcps:
                mc_root = _svc_root(mc.source_file)
                if "mcp" in ag_l or (ag_dir and mc_root == ag_dir) or mc_root in ("", ".vscode", ".cursor"):
                    report.add_relationship(AssetRelationship(agent, mc, "connects_to"))
            for ds in datasets:
                same_svc = bool(ag_dir and _svc_root(ds.source_file) == ag_dir and is_runner and not ag_is_test and not _is_test_or_script(ds.source_file))
                if ds.name.lower() in ag_l or "data" in ag_l or Path(ds.source_file).parent == Path(agent.source_file).parent or same_svc:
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
