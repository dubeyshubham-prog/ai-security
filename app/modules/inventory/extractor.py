import re
from pathlib import Path
from typing import List, Dict, Set, Optional

from app.modules.inventory.models import Asset, AssetType, InventoryReport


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

    # File extensions to analyze for content
    ANALYZABLE_EXTENSIONS: Set[str] = {".py", ".js", ".ts", ".yaml", ".yml", ".json", ".txt", ".md"}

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

            # Detect Dify-specific assets
            self._detect_dify_assets(report, content, file_asset.source_file)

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
