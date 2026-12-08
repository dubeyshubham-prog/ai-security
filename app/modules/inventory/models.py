from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional


class AssetType(Enum):
    MODEL = "model"
    AGENT = "agent"
    TOOL = "tool"
    KNOWLEDGE_BASE = "knowledge_base"
    PROMPT = "prompt"
    API = "api"
    DATASET = "dataset"


@dataclass
class Asset:
    id: str
    name: str
    type: AssetType
    source_file: str
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class InventoryReport:
    models: List[Asset] = field(default_factory=list)
    agents: List[Asset] = field(default_factory=list)
    tools: List[Asset] = field(default_factory=list)
    knowledge_bases: List[Asset] = field(default_factory=list)
    prompts: List[Asset] = field(default_factory=list)
    apis: List[Asset] = field(default_factory=list)
    datasets: List[Asset] = field(default_factory=list)

    def get_assets_by_type(self, asset_type: AssetType) -> List[Asset]:
        """Return assets filtered by type."""
        mapping = {
            AssetType.MODEL: self.models,
            AssetType.AGENT: self.agents,
            AssetType.TOOL: self.tools,
            AssetType.KNOWLEDGE_BASE: self.knowledge_bases,
            AssetType.PROMPT: self.prompts,
            AssetType.API: self.apis,
            AssetType.DATASET: self.datasets,
        }
        return mapping.get(asset_type, [])

    def all_assets(self) -> List[Asset]:
        """Return all assets as a flat list."""
        return (
            self.models
            + self.agents
            + self.tools
            + self.knowledge_bases
            + self.prompts
            + self.apis
            + self.datasets
        )

    def add_asset(self, asset: Asset) -> None:
        """Add an asset to the appropriate list based on its type."""
        mapping = {
            AssetType.MODEL: self.models,
            AssetType.AGENT: self.agents,
            AssetType.TOOL: self.tools,
            AssetType.KNOWLEDGE_BASE: self.knowledge_bases,
            AssetType.PROMPT: self.prompts,
            AssetType.API: self.apis,
            AssetType.DATASET: self.datasets,
        }
        if asset.type in mapping:
            mapping[asset.type].append(asset)
