import os
import sys
from pathlib import Path
from typing import List, Set

from app.modules.inventory.models import Asset, AssetType, InventoryReport
from app.modules.inventory.extractor import InventoryExtractor


class InventoryScanner:
    """Scans a project directory for inventory assets."""

    # File extensions to detect
    SUPPORTED_EXTENSIONS: Set[str] = {
        ".py", ".js", ".ts", ".yaml", ".yml", ".json"
    }

    # Directories to skip during scanning
    SKIP_DIRS: Set[str] = {
        ".git", "__pycache__", "node_modules", "venv", "env", ".venv",
        "dist", "build", ".pytest_cache", ".mypy_cache", ".tox",
        "coverage", ".coverage", "*.egg-info"
    }

    def __init__(self, project_path: str):
        self.project_path = Path(project_path).resolve()
        if not self.project_path.exists():
            raise ValueError(f"Project path does not exist: {project_path}")
        if not self.project_path.is_dir():
            raise ValueError(f"Project path is not a directory: {project_path}")

    def scan(self) -> InventoryReport:
        """Scan the project directory and return an InventoryReport."""
        report = InventoryReport()
        for file_path in self._discover_files():
            asset = self._create_asset(file_path)
            report.add_asset(asset)
        return report

    def _discover_files(self) -> List[Path]:
        """Recursively discover all files with supported extensions."""
        discovered: List[Path] = []
        for root, dirs, files in os.walk(self.project_path, topdown=True):
            # Modify dirs in-place to skip unwanted directories
            dirs[:] = [d for d in dirs if not self._should_skip_dir(d)]
            for file in files:
                file_path = Path(root) / file
                if self._is_supported_file(file_path):
                    discovered.append(file_path)
        return discovered

    def _should_skip_dir(self, dir_name: str) -> bool:
        """Check if a directory should be skipped."""
        return dir_name in self.SKIP_DIRS or dir_name.startswith(".")

    def _is_supported_file(self, file_path: Path) -> bool:
        """Check if file has a supported extension."""
        return file_path.suffix.lower() in self.SUPPORTED_EXTENSIONS

    def _create_asset(self, file_path: Path) -> Asset:
        """Create an Asset from a discovered file."""
        # Use relative path from project root as ID
        relative_path = file_path.relative_to(self.project_path)
        asset_id = str(relative_path).replace(os.sep, "/")
        name = file_path.name
        # Default type for now; will be refined by extractor later
        asset_type = AssetType.TOOL
        source_file = str(relative_path)
        metadata = {
            "file_type": file_path.suffix.lower(),
            "size_bytes": file_path.stat().st_size,
            "modified_time": file_path.stat().st_mtime,
            "category": "file"
        }
        return Asset(
            id=asset_id,
            name=name,
            type=asset_type,
            source_file=source_file,
            metadata=metadata
        )


def scan_project(project_path: str) -> InventoryReport:
    """
    Scan a project directory and extract AI assets.

    Flow:
    1. Scan files recursively
    2. Extract AI assets (models, frameworks) from file contents
    3. Return enhanced InventoryReport
    """
    scanner = InventoryScanner(project_path)
    report = scanner.scan()
    extractor = InventoryExtractor(project_path)
    return extractor.extract(report)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m app.modules.inventory.scanner <project_path>")
        sys.exit(1)

    project_path = sys.argv[1]
    try:
        report = scan_project(project_path)

        # Count assets by type
        total_files = len([a for a in report.tools if a.metadata.get("category") == "file"])
        models = len(report.models)
        agents = len(report.agents)
        tools = len([a for a in report.tools if a.metadata.get("category") == "framework"])
        knowledge_bases = len(report.knowledge_bases)
        prompts = len(report.prompts)
        apis = len(report.apis)
        datasets = len(report.datasets)

        print(f"Total Files: {total_files}")
        print(f"Models: {models}")
        print(f"Agents: {agents}")
        print(f"Tools: {tools}")
        print(f"Knowledge Bases: {knowledge_bases}")
        print(f"Prompts: {prompts}")
        print(f"APIs: {apis}")
        print(f"Datasets: {datasets}")

    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)
