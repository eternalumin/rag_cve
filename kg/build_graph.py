"""
Knowledge Graph Builder for CVE Risk Assessment
==========================================

Builds a knowledge graph connecting:
- CVEs to affected products
- CVEs to CVSS scores
- CVEs to MITRE ATT&CK techniques
- CVEs to threat actors
- Products to assets

Uses NetworkX for graph operations.
"""

import json
import logging
from pathlib import Path
from typing import Dict, List, Any, Tuple
from collections import defaultdict

import networkx as nx

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent.parent / "data"
GRAPH_DIR = Path(__file__).parent.parent / "kg"
GRAPH_DIR.mkdir(exist_ok=True)

MITRE_TACTICS = {
    "T1190": "Initial Access",
    "T1133": "External Remote Services",
    "T1078": "Valid Accounts",
    "T1059": "Command and Scripting Interpreter",
    "T1055": "Process Injection",
    "T1068": "Exploitation for Privilege Escalation",
    "T1484": "Domain Policy Modification",
    "T1505": "Server Software Component",
    "T0866": "Software Deployment Tools",
    "T1199": "Trusted Relationship",
    "T1547": "Boot or Logon Autostart Execution",
    "T1499": "Endpoint Denial of Service"
}

SEVERITY_COLORS = {
    "CRITICAL": "red",
    "HIGH": "orange",
    "MEDIUM": "yellow",
    "LOW": "green",
    "UNKNOWN": "gray"
}

class CVEKnowledgeGraph:
    """Knowledge graph for CVE risk assessment."""
    
    def __init__(self):
        self.graph = nx.DiGraph()
        self.cve_data = {}
        self.asset_data = {}
        
    def load_data(self, cve_path: str = None, asset_path: str = None):
        """Load CVE and asset data."""
        if cve_path is None:
            cve_path = DATA_DIR / "all_cves.json"
        
        if asset_path is None:
            asset_path = DATA_DIR / "asset_inventory.json"
        
        logger.info(f"Loading CVE data from {cve_path}")
        with open(cve_path, "r") as f:
            cves = json.load(f)
            for cve in cves:
                self.cve_data[cve["cve_id"]] = cve
        
        logger.info(f"Loaded {len(self.cve_data)} CVEs")
        
        if asset_path.exists():
            logger.info(f"Loading asset data from {asset_path}")
            with open(asset_path, "r") as f:
                assets = json.load(f)
                for asset in assets:
                    self.asset_data[asset["asset_id"]] = asset
            logger.info(f"Loaded {len(self.asset_data)} assets")
        else:
            logger.warning(f"Asset file not found: {asset_path}")
    
    def add_cve_node(self, cve_id: str, cve_info: Dict):
        """Add a CVE node to the graph."""
        self.graph.add_node(
            cve_id,
            node_type="cve",
            cvss_score=cve_info.get("cvss_score", 0),
            cvss_severity=cve_info.get("cvss_severity", "UNKNOWN"),
            description=cve_info.get("description", ""),
            is_kev=cve_info.get("is_kev", False),
            ransomware_use=cve_info.get("ransomware_use", "Unknown")
        )
        
        if cve_info.get("cvss_score", 0) >= 9.0:
            self.graph.add_edge(cve_id, "CRITICAL_SEVERITY", edge_type="has_severity")
        
        if cve_info.get("is_kev"):
            self.graph.add_edge(cve_id, "CISA_KEV", edge_type="in_catalog")
    
    def add_product_nodes(self, cve_id: str, products: List[str]):
        """Add product nodes and connect to CVE."""
        for product in products:
            product_normalized = self._normalize_product(product)
            
            self.graph.add_node(
                product_normalized,
                node_type="product",
                raw_name=product
            )
            
            self.graph.add_edge(
                cve_id,
                product_normalized,
                edge_type="affects"
            )
            
            self.graph.add_edge(
                product_normalized,
                cve_id,
                edge_type="vulnerable_to"
            )
    
    def add_mitre_edges(self, cve_id: str, techniques: List[str], tactics: List[str]):
        """Add MITRE ATT&CK relationships."""
        for technique in techniques:
            if not technique.startswith("T"):
                technique = f"T{technique}"
            
            tactic = MITRE_TACTICS.get(technique, "Unknown")
            
            self.graph.add_node(
                technique,
                node_type="mitre_technique",
                tactic=tactic
            )
            
            self.graph.add_edge(
                cve_id,
                technique,
                edge_type="uses_technique"
            )
            
            self.graph.add_edge(
                technique,
                tactic,
                edge_type="belongs_to_tactic"
            )
    
    def add_asset_exposure(self, asset_id: str, asset_info: Dict, affected_products: List[str]):
        """Add asset nodes and link to affected products."""
        self.graph.add_node(
            asset_id,
            node_type="asset",
            name=asset_info.get("name", ""),
            criticality=asset_info.get("criticality", "MEDIUM"),
            exposure=asset_info.get("exposure", "INTERNAL"),
            department=asset_info.get("department", "")
        )
        
        for product in affected_products:
            product_normalized = self._normalize_product(product)
            if self.graph.has_node(product_normalized):
                self.graph.add_edge(
                    asset_id,
                    product_normalized,
                    edge_type="runs"
                )
                
                vulnerable_cves = list(self.graph.predecessors(product_normalized))
                for cve_id in vulnerable_cves:
                    self.graph.add_edge(
                        asset_id,
                        cve_id,
                        edge_type="exposed_to"
                    )
    
    def _normalize_product(self, product: str) -> str:
        """Normalize product name for matching."""
        return product.lower().strip()
    
    def build_graph(self):
        """Build the complete knowledge graph."""
        logger.info("Building knowledge graph...")
        
        for cve_id, cve_info in self.cve_data.items():
            self.add_cve_node(cve_id, cve_info)
            
            products = cve_info.get("affected_products", [])
            if isinstance(products, list):
                self.add_product_nodes(cve_id, products)
            
            techniques = cve_info.get("attack_patterns", [])
            if isinstance(techniques, list):
                tactics = cve_info.get("mitre_tactics", [])
                self.add_mitre_edges(cve_id, techniques, tactics)
        
        for asset_id, asset_info in self.asset_data.items():
            software = asset_info.get("software", [])
            self.add_asset_exposure(asset_id, asset_info, software)
        
        logger.info(f"Graph built: {self.graph.number_of_nodes()} nodes, {self.graph.number_of_edges()} edges")
        
        return self.graph
    
    def get_cve_neighbors(self, cve_id: str) -> Dict[str, List]:
        """Get all neighbors of a CVE."""
        if not self.graph.has_node(cve_id):
            return {}
        
        neighbors = {
            "products": [],
            "techniques": [],
            "tactics": [],
            "assets": []
        }
        
        for neighbor in self.graph.neighbors(cve_id):
            if self.graph.nodes[neighbor].get("node_type") == "product":
                neighbors["products"].append(neighbor)
            elif self.graph.nodes[neighbor].get("node_type") == "mitre_technique":
                neighbors["techniques"].append(neighbor)
        
        for node in self.graph.nodes():
            if self.graph.nodes[node].get("node_type") == "asset":
                if self.graph.has_edge(node, cve_id):
                    neighbors["assets"].append(node)
        
        return neighbors
    
    def get_exploited_cves(self) -> List[str]:
        """Get CVEs from CISA KEV catalog."""
        return [node for node in self.graph.nodes() 
                if self.graph.nodes[node].get("is_kev", False)]
    
    def get_critical_cves(self) -> List[str]:
        """Get CVEs with CVSS >= 9.0."""
        return [node for node in self.graph.nodes()
                if self.graph.nodes[node].get("node_type") == "cve"
                and self.graph.nodes[node].get("cvss_score", 0) >= 9.0]
    
    def get_asset_risk_path(self, asset_id: str) -> List[Dict]:
        """Get risk path for an asset."""
        if not self.graph.has_node(asset_id):
            return []
        
        risk_path = []
        
        for cve_id in self.graph.neighbors(asset_id):
            if self.graph.nodes[cve_id].get("node_type") == "cve":
                cve_info = self.graph.nodes[cve_id]
                neighbors = self.get_cve_neighbors(cve_id)
                
                risk_path.append({
                    "cve_id": cve_id,
                    "cvss_score": cve_info.get("cvss_score", 0),
                    "cvss_severity": cve_info.get("cvss_severity", "UNKNOWN"),
                    "is_kev": cve_info.get("is_kev", False),
                    "affected_products": neighbors.get("products", []),
                    "attack_techniques": neighbors.get("techniques", [])
                })
        
        risk_path.sort(key=lambda x: (x["cvss_score"], x["is_kev"]), reverse=True)
        return risk_path
    
    def save_graph(self, filepath: str = None):
        """Save graph to file."""
        if filepath is None:
            filepath = GRAPH_DIR / "cve_graph.gpickle"
        
        nx.write_gpickle(self.graph, filepath)
        logger.info(f"Graph saved to {filepath}")
    
    def load_graph(self, filepath: str = None):
        """Load graph from file."""
        if filepath is None:
            filepath = GRAPH_DIR / "cve_graph.gpickle"
        
        if Path(filepath).exists():
            self.graph = nx.read_gpickle(filepath)
            logger.info(f"Graph loaded from {filepath}")
        else:
            logger.warning(f"Graph not found: {filepath}")
    
    def get_graph_stats(self) -> Dict:
        """Get graph statistics."""
        cve_count = sum(1 for n in self.graph.nodes() 
                       if self.graph.nodes[n].get("node_type") == "cve")
        product_count = sum(1 for n in self.graph.nodes() 
                           if self.graph.nodes[n].get("node_type") == "product")
        asset_count = sum(1 for n in self.graph.nodes() 
                         if self.graph.nodes[n].get("node_type") == "asset")
        technique_count = sum(1 for n in self.graph.nodes() 
                             if self.graph.nodes[n].get("node_type") == "mitre_technique")
        
        return {
            "total_nodes": self.graph.number_of_nodes(),
            "total_edges": self.graph.number_of_edges(),
            "cve_count": cve_count,
            "product_count": product_count,
            "asset_count": asset_count,
            "technique_count": technique_count,
            "kev_cves": len(self.get_exploited_cves()),
            "critical_cves": len(self.get_critical_cves())
        }


def main():
    """Build the knowledge graph."""
    logger.info("=" * 60)
    logger.info("Building CVE Knowledge Graph")
    logger.info("=" * 60)
    
    kg = CVEKnowledgeGraph()
    
    cve_path = DATA_DIR / "all_cves.json"
    asset_path = DATA_DIR / "asset_inventory.json"
    
    if not cve_path.exists():
        logger.info("Data not found. Running data download...")
        import subprocess
        subprocess.run(["python", "data/download_cve_data.py"])
    
    kg.load_data(str(cve_path), str(asset_path))
    kg.build_graph()
    kg.save_graph()
    
    stats = kg.get_graph_stats()
    logger.info("\n" + "=" * 60)
    logger.info("GRAPH STATISTICS")
    logger.info("=" * 60)
    for key, value in stats.items():
        logger.info(f"  {key}: {value}")
    
    return kg


if __name__ == "__main__":
    main()
