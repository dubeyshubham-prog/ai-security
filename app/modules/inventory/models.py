from enum import Enum
from dataclasses import dataclass, field
from typing import Dict, List, Any, Set


class AssetType(Enum):
    MODEL = "model"
    FRAMEWORK = "framework"
    AGENT = "agent"
    KNOWLEDGE_BASE = "knowledge_base"
    PROMPT = "prompt"
    API = "api"
    DATASET = "dataset"
    TOOL = "tool"
    MCP = "mcp"
    INFRA = "infra"


@dataclass
class Asset:
    name: str
    asset_type: AssetType
    source_file: str
    line_number: int = 0
    context: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    # Data lineage fields
    dependencies: List[str] = field(default_factory=list)
    data_sources: List[str] = field(default_factory=list)
    consumed_by: List[str] = field(default_factory=list)
    # Stage 4: Risk & governance fields
    risk_level: str = "low"  # critical, high, medium, low
    risk_score: int = 0
    risk_reasons: List[str] = field(default_factory=list)
    ownership: str = "known"  # known | shadow

    def __hash__(self):
        return hash((self.name, self.asset_type, self.source_file))

    def __eq__(self, other):
        if not isinstance(other, Asset):
            return False
        return (
            self.name == other.name
            and self.asset_type == other.asset_type
            and self.source_file == other.source_file
        )

    @property
    def asset_id(self) -> str:
        """Generate a unique asset ID for referencing."""
        return f"{self.asset_type.value}:{self.name}:{self.source_file}"


@dataclass
class AssetRelationship:
    source_asset: Asset
    target_asset: Asset
    relationship_type: str  # uses, calls, reads_from, connects_to, exposes, authenticates_with

    def __hash__(self):
        return hash((self.source_asset.asset_id, self.target_asset.asset_id, self.relationship_type))

    def __eq__(self, other):
        if not isinstance(other, AssetRelationship):
            return False
        return (
            self.source_asset.asset_id == other.source_asset.asset_id
            and self.target_asset.asset_id == other.target_asset.asset_id
            and self.relationship_type == other.relationship_type
        )


@dataclass
class InventoryReport:
    models: List[Asset] = field(default_factory=list)
    frameworks: List[Asset] = field(default_factory=list)
    agents: List[Asset] = field(default_factory=list)
    knowledge_bases: List[Asset] = field(default_factory=list)
    prompts: List[Asset] = field(default_factory=list)
    apis: List[Asset] = field(default_factory=list)
    datasets: List[Asset] = field(default_factory=list)
    tools: List[Asset] = field(default_factory=list)
    mcps: List[Asset] = field(default_factory=list)
    infras: List[Asset] = field(default_factory=list)
    relationships: List[AssetRelationship] = field(default_factory=list)
    scanned_files: List[str] = field(default_factory=list)
    bom_items: List[Dict[str, Any]] = field(default_factory=list)
    risk_findings: List[Dict[str, Any]] = field(default_factory=list)
    attack_paths: List[Dict[str, Any]] = field(default_factory=list)
    trifecta_findings: List[Dict[str, Any]] = field(default_factory=list)
    mcp_audit_findings: List[Dict[str, Any]] = field(default_factory=list)
    trust_tier_findings: List[Dict[str, Any]] = field(default_factory=list)
    repo_tool_audit_findings: List[Dict[str, Any]] = field(default_factory=list)
    bom_risk_findings: List[Dict[str, Any]] = field(default_factory=list)
    _asset_set: Set[Asset] = field(default_factory=set, repr=False, compare=False)
    _rel_set: Set[AssetRelationship] = field(default_factory=set, repr=False, compare=False)

    def _type_map(self) -> Dict[AssetType, List[Asset]]:
        return {
            AssetType.MODEL: self.models,
            AssetType.FRAMEWORK: self.frameworks,
            AssetType.AGENT: self.agents,
            AssetType.KNOWLEDGE_BASE: self.knowledge_bases,
            AssetType.PROMPT: self.prompts,
            AssetType.API: self.apis,
            AssetType.DATASET: self.datasets,
            AssetType.TOOL: self.tools,
            AssetType.MCP: self.mcps,
            AssetType.INFRA: self.infras,
        }

    def get_assets_by_type(self, asset_type: AssetType) -> List[Asset]:
        return self._type_map().get(asset_type, [])

    def all_assets(self) -> List[Asset]:
        result: List[Asset] = []
        for lst in self._type_map().values():
            result.extend(lst)
        return result

    def add_asset(self, asset: Asset) -> None:
        assets_list = self._type_map().get(asset.asset_type)
        if assets_list is not None and asset not in self._asset_set:
            self._asset_set.add(asset)
            assets_list.append(asset)

    def add_relationship(self, relationship: AssetRelationship) -> None:
        """Add a relationship in O(1) if not already present."""
        if relationship not in self._rel_set:
            self._rel_set.add(relationship)
            self.relationships.append(relationship)

    def get_top_assets_per_category(self, top_n: int = 10) -> Dict[AssetType, List[Asset]]:
        """Get top N assets per category based on occurrence count."""
        result = {}
        for asset_type in AssetType:
            assets = self.get_assets_by_type(asset_type)
            name_counts: Dict[str, int] = {}
            for asset in assets:
                cnt = int(asset.metadata.get("occurrences", 1))
                name_counts[asset.name] = name_counts.get(asset.name, 0) + cnt
            sorted_names = sorted(name_counts.items(), key=lambda x: (-x[1], x[0]))
            top_names = [name for name, _ in sorted_names[:top_n]]
            top_assets = []
            for name in top_names:
                for asset in assets:
                    if asset.name == name:
                        top_assets.append(asset)
                        break
            result[asset_type] = top_assets
        return result
