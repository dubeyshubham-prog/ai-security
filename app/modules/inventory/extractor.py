import re
from pathlib import Path
from typing import List, Dict, Set, Optional

from app.modules.inventory.models import Asset, AssetType, InventoryReport
from app.modules.inventory.scanner import InventoryScanner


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
        AssetType.TOOL: [
            r"\blangchain\b",
            r"\blanggraph\b",
            r"\bcrewai\b",
            r"\bautogen\b",
            r"\bllama_index\b",
            r"\bllama-index\b",
        ]
    }

    # File extensions to analyze for content
    ANALYZABLE_EXTENSIONS: Set[str] = {".py", ".js", ".ts", ".yaml", ".yml", ".json"}

    def __init__(self, project_path: str):
        self.project_path = Path(project_path).resolve()
        self.scanner = InventoryScanner(project_path)

    def extract(self, report: Optional[InventoryReport] = None) -> InventoryReport:
        """Extract AI assets from project files and enhance the report."""
        if report is None:
            report = self.scanner.scan()

        # Get all file assets from the report (these represent discovered files)
        file_assets = [asset for asset in report.all_assets() if asset.type == AssetType.TOOL]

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
                self._add_model_asset(report, model_name, file_asset.source_file)

            # Detect frameworks
            detected_frameworks = self._detect_patterns(content, self.FRAMEWORK_PATTERNS)
            for framework_name in detected_frameworks:
                self._add_framework_asset(report, framework_name, file_asset.source_file)

        return report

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

    def _add_model_asset(self, report: InventoryReport, model_name: str, source_file: str) -> None:
        """Add a model asset to the report if not already present."""
        asset_id = f"model:{model_name}:{source_file}"
        # Check if already exists
        existing = [a for a in report.models if a.id == asset_id]
        if existing:
            return

        asset = Asset(
            id=asset_id,
            name=model_name,
            type=AssetType.MODEL,
            source_file=source_file,
            metadata={"detection_method": "pattern_match"}
        )
        report.add_asset(asset)

    def _add_framework_asset(self, report: InventoryReport, framework_name: str, source_file: str) -> None:
        """Add a framework asset to the report if not already present."""
        # Normalize framework name
        normalized = framework_name.replace("-", "_")
        asset_id = f"framework:{normalized}:{source_file}"
        # Check if already exists
        existing = [a for a in report.tools if a.id == asset_id]
        if existing:
            return

        asset = Asset(
            id=asset_id,
            name=normalized,
            type=AssetType.TOOL,
            source_file=source_file,
            metadata={"detection_method": "pattern_match", "category": "framework"}
        )
        report.add_asset(asset)


def extract_inventory(project_path: str) -> InventoryReport:
    """Convenience function to scan and extract in one call."""
    extractor = InventoryExtractor(project_path)
    return extractor.extract()
