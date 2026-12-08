import re
from pathlib import Path
from typing import List, Dict, Set, Optional

from app.modules.inventory.models import Asset, AssetType, InventoryReport, AssetRelationship


class InventoryExtractor:
    """Extracts AI assets (models, frameworks) from scanned source files."""

    # Patterns for model detection
    MODEL_PATTERNS: Dict[AssetType, List[str]] = {
        AssetType.MODEL: [
            r"\bopenai\b",
            r"\bgemini\b",
            r"\banthropic\b",
            r"\bollama\b",
        ]
    }

    # Patterns for framework detection
    FRAMEWORK_PATTERNS: Dict[AssetType, List[str]] = {
        AssetType.FRAMEWORK: [
            r"\blangchain\b",
            r"\blanggraph\b",
            r"\bcrewai\b",
            r"\bautogen\b",
            r"\bllama_index\b",
            r"\bllama-index\b",
        ]
    }

    # Dify-specific patterns
    AGENT_PATTERNS: Dict[AssetType, List[str]] = {
        AssetType.AGENT: [
            r"app\.yaml",
            r"workflow\s*[:=]",
            r"agent\s*[:=]",
            r"agent_config",
            r"agent_definition",
        ]
    }

    KNOWLEDGE_BASE_PATTERNS: Dict[AssetType, List[str]] = {
        AssetType.KNOWLEDGE_BASE: [
            r"vector_store",
            r"retrieval_config",
            r"knowledge_setting",
            r"embedding_model",
            r"vector_db",
        ]
    }

    PROMPT_PATTERNS: Dict[AssetType, List[str]] = {
        AssetType.PROMPT: [
            r"system_prompt",
            r"prompt_template",
            r"template_string",
            r"role_prompt",
            r"prompt\s*[:=]",
        ]
    }

    API_PATTERNS: Dict[AssetType, List[str]] = {
        AssetType.API: [
            r"http[s]?://[^\s\"']+",
            r"rest_integration",
            r"webhook",
            r"api_endpoint",
            r"external_api",
        ]
    }

    DATASET_PATTERNS: Dict[AssetType, List[str]] = {
        AssetType.DATASET: [
            r"\.csv\b",
            r"\.json\b",
            r"\.parquet\b",
            r"document_repository",
            r"dataset\s*[:=]",
        ]
    }

    # Tool patterns
    TOOL_PATTERNS: Dict[AssetType, List[str]] = {
        AssetType.TOOL: [
            r"@tool\b",
            r"@function_tool\b",
            r"Tool\s*\(",
            r"def\s+\w+_tool\s*\(",
            r"tools\s*=\s*\[",
        ]
    }

    # File extensions to analyze for content
    ANALYZABLE_EXTENSIONS: Set[str] = {".py", ".js", ".ts", ".yaml", ".yml", ".json", ".txt", ".md"}

    # Relationship patterns: source_asset_type -> list of (pattern, target_asset_type, relationship_type)
    RELATIONSHIP_PATTERNS = {
        AssetType.AGENT: [
            (r"model[_\s-]?name\s*[:=]\s*[\"']([^\"']+)[\"']", AssetType.MODEL, "uses"),
            (r"llm\s*[:=]\s*(\w+)", AssetType.MODEL, "uses"),
            (r"prompt\s*[:=]\s*[\"']([^\"']+)[\"']", AssetType.PROMPT, "uses"),
            (r"knowledge_base\s*[:=]\s*(\w+)", AssetType.KNOWLEDGE_BASE, "uses"),
            (r"tools\s*=\s*\[([^\]]+)\]", AssetType.TOOL, "uses"),
            (r"api[_\s-]?client\s*[:=]\s*(\w+)", AssetType.API, "calls"),
            (r"vector_store\s*[:=]\s*(\w+)", AssetType.KNOWLEDGE_BASE, "uses"),
            (r"embedding_model\s*[:=]\s*[\"']([^\"']+)[\"']", AssetType.MODEL, "uses"),
        ],
        AssetType.MODEL: [
            (r"api[_\s-]?key\s*[:=]\s*[\"']([^\"']+)[\"']", AssetType.API, "authenticates_with"),
            (r"base_url\s*[:=]\s*[\"']([^\"']+)[\"']", AssetType.API, "connects_to"),
        ],
        AssetType.TOOL: [
            (r"requests\.(get|post|put|delete)", AssetType.API, "calls"),
            (r"api[_\s-]?endpoint\s*[:=]\s*[\"']([^\"']+)[\"']", AssetType.API, "calls"),
            (r"http[s]?://[^\s\"']+", AssetType.API, "calls"),
        ],
        AssetType.PROMPT: [
            (r"\{\{(\w+)\}\}", AssetType.DATASET, "references"),
        ],
    }

    def __init__(self, project_path: str):
        self.project_path = Path(project_path).resolve()

    def extract(self, report: InventoryReport) -> InventoryReport:
        """Extract AI assets from project files and enhance the report."""
        # Get all file assets from the report (these represent discovered files)
        file_assets = [asset for asset in report.all_assets() if asset.asset_type == AssetType.FRAMEWORK]

        for file_asset in file_assets:
            file_path = self.project_path / file_asset.source_file
            if not file_path.exists():
                continue

            if file_path.suffix.lower() not in self.ANALYZABLE_EXTENSIONS:
                continue

            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue

            # Detect models
            detected_models = self._detect_patterns(content, self.MODEL_PATTERNS)
            for model_name in detected_models:
                self._add_asset(report, model_name, file_asset.source_file, AssetType.MODEL, content)

            # Detect frameworks
            detected_frameworks = self._detect_patterns(content, self.FRAMEWORK_PATTERNS)
            for framework_name in detected_frameworks:
                self._add_asset(report, framework_name, file_asset.source_file, AssetType.FRAMEWORK, content)

            # Detect tools
            detected_tools = self._detect_patterns(content, self.TOOL_PATTERNS)
            for tool_name in detected_tools:
                self._add_asset(report, tool_name, file_asset.source_file, AssetType.TOOL, content)

            # Detect Dify-specific assets
            self._detect_dify_assets(report, content, file_asset.source_file)

        # After all assets are extracted, detect relationships
        self._detect_relationships(report)
        
        # Compute data lineage fields
        self._compute_data_lineage(report)
        
        return report

    def _detect_dify_assets(self, report: InventoryReport, content: str, source_file: str) -> None:
        """Detect Dify-specific assets in the content."""
        # Agents
        detected_agents = self._detect_patterns(content, self.AGENT_PATTERNS)
        for agent_name in detected_agents:
            self._add_asset(report, agent_name, source_file, AssetType.AGENT, content)

        # Knowledge Bases
        detected_kbs = self._detect_patterns(content, self.KNOWLEDGE_BASE_PATTERNS)
        for kb_name in detected_kbs:
            self._add_asset(report, kb_name, source_file, AssetType.KNOWLEDGE_BASE, content)

        # Prompts
        detected_prompts = self._detect_patterns(content, self.PROMPT_PATTERNS)
        for prompt_name in detected_prompts:
            self._add_asset(report, prompt_name, source_file, AssetType.PROMPT, content)

        # APIs
        detected_apis = self._detect_patterns(content, self.API_PATTERNS)
        for api_name in detected_apis:
            self._add_asset(report, api_name, source_file, AssetType.API, content)

        # Datasets
        detected_datasets = self._detect_patterns(content, self.DATASET_PATTERNS)
        for dataset_name in detected_datasets:
            self._add_asset(report, dataset_name, source_file, AssetType.DATASET, content)

    def _detect_patterns(self, content: str, patterns: Dict[AssetType, List[str]]) -> Set[str]:
        """Detect patterns in content and return matched names."""
        detected: Set[str] = set()
        for asset_type, pattern_list in patterns.items():
            for pattern in pattern_list:
                matches = re.findall(pattern, content, re.IGNORECASE)
                for match in matches:
                    # Normalize the match (lowercase for consistency)
                    detected.add(match.lower())
        return detected

    def _add_asset(self, report: InventoryReport, name: str, source_file: str, asset_type: AssetType, content: str) -> None:
        """Add an asset to the report if not already present."""
        # Find line number and context for the first occurrence
        line_number = 0
        context = ""
        lines = content.splitlines()
        for i, line in enumerate(lines):
            if name.lower() in line.lower():
                line_number = i + 1
                context = line.strip()[:200]  # Limit context length
                break

        asset_id = f"{asset_type.value}:{name}:{source_file}"
        # Check if already exists (by id)
        existing_assets = report.get_assets_by_type(asset_type)
        if any(a.name == name and a.source_file == source_file for a in existing_assets):
            return

        asset = Asset(
            name=name,
            asset_type=asset_type,
            source_file=source_file,
            line_number=line_number,
            context=context,
            metadata={"detection_method": "pattern_match"}
        )
        report.add_asset(asset)

    def _detect_relationships(self, report: InventoryReport) -> None:
        """Detect relationships between assets based on source code patterns."""
        # Group assets by source file for file-level relationship detection
        files_assets: Dict[str, List[Asset]] = {}
        for asset in report.all_assets():
            files_assets.setdefault(asset.source_file, []).append(asset)
        
        # For each file, detect relationships based on patterns
        for source_file, assets in files_assets.items():
            file_path = self.project_path / source_file
            if not file_path.exists():
                continue
            try:
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                self._detect_file_relationships(report, content, assets)
            except Exception:
                pass
        
        # Cross-file relationships based on naming conventions
        self._detect_cross_file_relationships(report)

    def _detect_file_relationships(self, report: InventoryReport, content: str, assets: List[Asset]) -> None:
        """Detect relationships between assets within the same file."""
        for source_asset in assets:
            patterns = self.RELATIONSHIP_PATTERNS.get(source_asset.asset_type, [])
            for pattern, target_type, rel_type in patterns:
                matches = re.findall(pattern, content, re.IGNORECASE)
                for match in matches:
                    target_name = match if isinstance(match, str) else (match[0] if match else "")
                    target_name = target_name.strip()
                    if not target_name:
                        continue
                    
                    # Find target asset in report
                    target_asset = self._find_asset_by_name(report, target_name, target_type)
                    if target_asset and target_asset != source_asset:
                        relationship = AssetRelationship(
                            source_asset=source_asset,
                            target_asset=target_asset,
                            relationship_type=rel_type
                        )
                        report.add_relationship(relationship)

    def _detect_cross_file_relationships(self, report: InventoryReport) -> None:
        """Detect relationships across files based on naming conventions."""
        # Build lookup maps
        agents = report.get_assets_by_type(AssetType.AGENT)
        models = {a.name.lower(): a for a in report.get_assets_by_type(AssetType.MODEL)}
        prompts = {a.name.lower(): a for a in report.get_assets_by_type(AssetType.PROMPT)}
        kbs = {a.name.lower(): a for a in report.get_assets_by_type(AssetType.KNOWLEDGE_BASE)}
        apis = {a.name.lower(): a for a in report.get_assets_by_type(AssetType.API)}
        tools = {a.name.lower(): a for a in report.get_assets_by_type(AssetType.TOOL)}
        datasets = {a.name.lower(): a for a in report.get_assets_by_type(AssetType.DATASET)}
        
        for agent in agents:
            agent_name_lower = agent.name.lower()
            
            # Heuristic: agent name contains model name
            for model_name, model_asset in models.items():
                if model_name in agent_name_lower or agent_name_lower in model_name:
                    report.add_relationship(AssetRelationship(agent, model_asset, "uses"))
            
            # Heuristic: agent name suggests prompt usage
            for prompt_name, prompt_asset in prompts.items():
                if prompt_name in agent_name_lower or "prompt" in agent_name_lower:
                    report.add_relationship(AssetRelationship(agent, prompt_asset, "uses"))
            
            # Heuristic: agent name suggests knowledge base
            for kb_name, kb_asset in kbs.items():
                if kb_name in agent_name_lower or "knowledge" in agent_name_lower or "kb" in agent_name_lower:
                    report.add_relationship(AssetRelationship(agent, kb_asset, "uses"))
            
            # Heuristic: agent name suggests API usage
            for api_name, api_asset in apis.items():
                if api_name in agent_name_lower or "api" in agent_name_lower or "client" in agent_name_lower:
                    report.add_relationship(AssetRelationship(agent, api_asset, "calls"))
            
            # Heuristic: agent name suggests tool usage
            for tool_name, tool_asset in tools.items():
                if tool_name in agent_name_lower or "tool" in agent_name_lower:
                    report.add_relationship(AssetRelationship(agent, tool_asset, "uses"))
            
            # Heuristic: agent name suggests dataset usage
            for dataset_name, dataset_asset in datasets.items():
                if dataset_name in agent_name_lower or "data" in agent_name_lower:
                    report.add_relationship(AssetRelationship(agent, dataset_asset, "uses"))

    def _find_asset_by_name(self, report: InventoryReport, name: str, asset_type: AssetType) -> Optional[Asset]:
        """Find asset by name and type in report."""
        candidates = report.get_assets_by_type(asset_type)
        name_lower = name.lower()
        for asset in candidates:
            if asset.name.lower() == name_lower or name_lower in asset.name.lower():
                return asset
        return None

    def _compute_data_lineage(self, report: InventoryReport) -> None:
        """Compute data lineage fields: dependencies, data_sources, consumed_by."""
        # Build asset ID lookup for quick reference
        asset_by_id = {asset.asset_id: asset for asset in report.all_assets()}
        
        # First pass: collect agent dependencies from relationships
        agent_dependencies: Dict[str, List[str]] = {}  # agent_id -> list of dependency asset_ids
        kb_dataset_consumers: Dict[str, List[str]] = {}  # kb/dataset_id -> list of consumer asset_ids
        
        for rel in report.relationships:
            source_id = rel.source_asset.asset_id
            target_id = rel.target_asset.asset_id
            rel_type = rel.relationship_type
            
            # Track agent dependencies (all relationship types from agent)
            if rel.source_asset.asset_type == AssetType.AGENT:
                if source_id not in agent_dependencies:
                    agent_dependencies[source_id] = []
                if target_id not in agent_dependencies[source_id]:
                    agent_dependencies[source_id].append(target_id)
            
            # Track consumers of KBs and Datasets
            if rel.target_asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
                if target_id not in kb_dataset_consumers:
                    kb_dataset_consumers[target_id] = []
                if source_id not in kb_dataset_consumers[target_id]:
                    kb_dataset_consumers[target_id].append(source_id)
        
        # Second pass: populate the new fields on assets
        for asset in report.all_assets():
            asset_id = asset.asset_id
            
            # For agents: populate dependencies and data_sources
            if asset.asset_type == AssetType.AGENT:
                deps = agent_dependencies.get(asset_id, [])
                asset.dependencies = deps
                
                # data_sources: filter dependencies to only KBs and Datasets
                data_source_ids = []
                for dep_id in deps:
                    dep_asset = asset_by_id.get(dep_id)
                    if dep_asset and dep_asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
                        data_source_ids.append(dep_id)
                asset.data_sources = data_source_ids
            
            # For KBs and Datasets: populate consumed_by
            elif asset.asset_type in (AssetType.KNOWLEDGE_BASE, AssetType.DATASET):
                asset.consumed_by = kb_dataset_consumers.get(asset_id, [])
