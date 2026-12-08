from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional


class AssetType(Enum):
    MODEL = "model"
    FRAMEWORK = "framework"
    # Dify-specific asset types
    AGENT = "agent"
    KNOWLEDGE_BASE = "knowledge_base"
    PROMPT = "prompt"
    API = "api"
    DATASET = "dataset"
    TOOL = "tool"


@dataclass
class Asset:
    name: str
    asset_type: AssetType
    source_file: str
    line_number: int = 0
    context: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    # Data lineage fields (new)
    dependencies: List[str] = field(default_factory=list)  # For agents: list of asset IDs this agent depends on
    data_sources: List[str] = field(default_factory=list)  # For agents: list of KB/Dataset asset IDs this agent reads from
    consumed_by: List[str] = field(default_factory=list)   # For KBs/Datasets: list of asset IDs that consume this

    def __hash__(self):
        return hash((self.name, self.asset_type, self.source_file))

    def __eq__(self, other):
        if not isinstance(other, Asset):
            return False
        return (self.name == other.name and 
                self.asset_type == other.asset_type and 
                self.source_file == other.source_file)

    @property
    def asset_id(self) -> str:
        """Generate a unique asset ID for referencing."""
        return f"{self.asset_type.value}:{self.name}:{self.source_file}"


@dataclass
class AssetRelationship:
    source_asset: Asset
    target_asset: Asset
    relationship_type: str  # e.g., "uses", "calls", "references", "contains"


@dataclass
class InventoryReport:
    models: List[Asset] = field(default_factory=list)
    frameworks: List[Asset] = field(default_factory=list)
    # Dify-specific asset collections
    agents: List[Asset] = field(default_factory=list)
    knowledge_bases: List[Asset] = field(default_factory=list)
    prompts: List[Asset] = field(default_factory=list)
    apis: List[Asset] = field(default_factory=list)
    datasets: List[Asset] = field(default_factory=list)
    tools: List[Asset] = field(default_factory=list)
    relationships: List[AssetRelationship] = field(default_factory=list)

    def get_assets_by_type(self, asset_type: AssetType) -> List[Asset]:
        mapping = {
            AssetType.MODEL: self.models,
            AssetType.FRAMEWORK: self.frameworks,
            AssetType.AGENT: self.agents,
            AssetType.KNOWLEDGE_BASE: self.knowledge_bases,
            AssetType.PROMPT: self.prompts,
            AssetType.API: self.apis,
            AssetType.DATASET: self.datasets,
            AssetType.TOOL: self.tools,
        }
        return mapping.get(asset_type, [])

    def all_assets(self) -> List[Asset]:
        return (self.models + self.frameworks + self.agents + 
                self.knowledge_bases + self.prompts + self.apis + self.datasets + self.tools)

    def add_asset(self, asset: Asset) -> None:
        mapping = {
            AssetType.MODEL: self.models,
            AssetType.FRAMEWORK: self.frameworks,
            AssetType.AGENT: self.agents,
            AssetType.KNOWLEDGE_BASE: self.knowledge_bases,
            AssetType.PROMPT: self.prompts,
            AssetType.API: self.apis,
            AssetType.DATASET: self.datasets,
            AssetType.TOOL: self.tools,
        }
        assets_list = mapping.get(asset.asset_type)
        if assets_list is not None:
            if asset not in assets_list:
                assets_list.append(asset)

    def add_relationship(self, relationship: AssetRelationship) -> None:
        """Add a relationship if not already present."""
        if relationship not in self.relationships:
            self.relationships.append(relationship)

    def get_top_assets_per_category(self, top_n: int = 10) -> Dict[AssetType, List[Asset]]:
        """Get top N assets per category based on occurrence count."""
        result = {}
        for asset_type in AssetType:
            assets = self.get_assets_by_type(asset_type)
            # Count occurrences by name
            name_counts = {}
            for asset in assets:
                name_counts[asset.name] = name_counts.get(asset.name, 0) + 1
            
            # Sort by count descending, then by name
            sorted_names = sorted(name_counts.items(), key=lambda x: (-x[1], x[0]))
            top_names = [name for name, _ in sorted_names[:top_n]]
            
            # Get first asset for each top name (to preserve context)
            top_assets = []
            for name in top_names:
                for asset in assets:
                    if asset.name == name:
                        top_assets.append(asset)
                        break
            result[asset_type] = top_assets
        return result
