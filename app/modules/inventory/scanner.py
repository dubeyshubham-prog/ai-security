import os
import sys
from pathlib import Path
from typing import List, Set

from app.modules.inventory.models import AssetType, InventoryReport
from app.modules.inventory.extractor import InventoryExtractor


class InventoryScanner:
    """Scans a project directory for AI-relevant files and manifests."""

    SUPPORTED_EXTENSIONS: Set[str] = {
        ".py", ".js", ".ts", ".tsx", ".jsx", ".yaml", ".yml", ".json", ".toml", ".txt", ".md", ".env"
    }

    SKIP_DIRS: Set[str] = {
        ".git", "__pycache__", "node_modules", "venv", "env", ".venv",
        "dist", "build", ".pytest_cache", ".mypy_cache", ".tox",
        "coverage", ".coverage", ".next", ".turbo", "volumes", "logs",
        "i18n", "locales", "images", "patches", "e2e",
        "tests", "__tests__", "unit_tests", "integration_tests", "fixtures",
        "docs", "dify-ui-docs", "demos",
    }

    def __init__(self, project_path: str):
        self.project_path = Path(project_path).resolve()
        if not self.project_path.exists():
            raise ValueError(f"Project path does not exist: {project_path}")
        if not self.project_path.is_dir():
            raise ValueError(f"Project path is not a directory: {project_path}")

    def scan(self) -> InventoryReport:
        """Scan the project directory and record relative file paths for extraction."""
        report = InventoryReport()
        for file_path in self._discover_files():
            rel = str(file_path.relative_to(self.project_path)).replace(os.sep, "/")
            report.scanned_files.append(rel)
        return report

    def _discover_files(self) -> List[Path]:
        discovered: List[Path] = []
        for root, dirs, files in os.walk(self.project_path, topdown=True):
            dirs[:] = [d for d in dirs if not self._should_skip_dir(d)]
            for file in files:
                file_path = Path(root) / file
                if self._is_supported_file(file_path):
                    discovered.append(file_path)
        return discovered

    def _should_skip_dir(self, dir_name: str) -> bool:
        return dir_name in self.SKIP_DIRS or (dir_name.startswith(".") and dir_name not in (".github",))

    def _is_supported_file(self, file_path: Path) -> bool:
        fname = file_path.name.lower()
        if fname.endswith((".test.ts", ".test.tsx", ".test.js", ".spec.ts", ".spec.tsx", ".stories.tsx", ".d.ts")):
            return False
        if file_path.suffix.lower() in (".csv", ".parquet", ".jsonl"):
            return True
        if fname.startswith(".env") or "dockerfile" in fname or fname in (
            ".cursorrules", ".windsurfrules", ".clinerules",
            "uv.lock", "poetry.lock", "pnpm-lock.yaml", "package-lock.json",
        ):
            return True
        return file_path.suffix.lower() in self.SUPPORTED_EXTENSIONS


def scan_project(project_path: str) -> InventoryReport:
    """
    Scan a project directory and extract AI assets, BOM, relationships, and risk paths.
    """
    scanner = InventoryScanner(project_path)
    report = scanner.scan()
    extractor = InventoryExtractor(project_path)
    report = extractor.extract(report)
    return report


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python -m app.modules.inventory.scanner <project_path>")
        sys.exit(1)

    project_path = sys.argv[1]
    try:
        report = scan_project(project_path)
        print(f"Scanned {len(report.scanned_files)} files -> {len(report.all_assets())} assets, {len(report.relationships)} relationships, {len(report.attack_paths)} attack paths")
        top_assets = report.get_top_assets_per_category(5)
        for asset_type, assets in top_assets.items():
            if assets:
                print(f"\n=== {asset_type.value.upper()} ({len(report.get_assets_by_type(asset_type))}) ===")
                for i, asset in enumerate(assets, 1):
                    print(f"  {i}. {asset.name} [{asset.risk_level}] ({asset.source_file}:{asset.line_number})")
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)
