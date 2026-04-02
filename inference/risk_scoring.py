"""
Risk Scoring Engine
==================

Calculates CVE risk scores based on:
- CVSS score
- Exploitability (KEV status)
- Asset exposure
- Business impact
"""

import json
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional

import networkx as nx

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent.parent / "data"
GRAPH_DIR = Path(__file__).parent.parent / "kg"


class RiskScorer:
    """
    CVE Risk Scoring Engine.
    """
    
    def __init__(self):
        self.cve_data = {}
        self.asset_data = {}
        self.knowledge_graph = None
        self._load_data()
    
    def _load_data(self):
        """Load CVE and asset data."""
        cve_path = DATA_DIR / "all_cves.json"
        asset_path = DATA_DIR / "asset_inventory.json"
        
        if cve_path.exists():
            with open(cve_path, "r") as f:
                cves = json.load(f)
                self.cve_data = {cve["cve_id"]: cve for cve in cves}
            logger.info(f"Loaded {len(self.cve_data)} CVEs")
        
        if asset_path.exists():
            with open(asset_path, "r") as f:
                assets = json.load(f)
                self.asset_data = {a["asset_id"]: a for a in assets}
            logger.info(f"Loaded {len(self.asset_data)} assets")
        
        graph_path = GRAPH_DIR / "cve_graph.gpickle"
        if graph_path.exists():
            self.knowledge_graph = nx.read_gpickle(graph_path)
    
    def calculate_base_risk(self, cve_id: str) -> float:
        """Calculate base risk score for a CVE (0-100)."""
        if cve_id not in self.cve_data:
            return 0.0
        
        cve = self.cve_data[cve_id]
        
        cvss_score = cve.get("cvss_score", 0)
        is_kev = cve.get("is_kev", False)
        ransomware_use = cve.get("ransomware_use", "Unknown")
        
        cvss_component = (cvss_score / 10.0) * 50
        
        kev_component = 30 if is_kev else 0
        
        ransomware_map = {
            "Extensive": 20,
            "Active": 15,
            "Suspected": 5,
            "Unknown": 0
        }
        ransomware_component = ransomware_map.get(ransomware_use, 0)
        
        total_risk = min(100, cvss_component + kev_component + ransomware_component)
        
        return round(total_risk, 2)
    
    def calculate_asset_risk(self, asset_id: str) -> Dict[str, Any]:
        """Calculate risk score for an asset."""
        if asset_id not in self.asset_data:
            return {"error": "Asset not found"}
        
        asset = self.asset_data[asset_id]
        
        criticality_weights = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        exposure_weights = {"EXTERNAL": 4, "PUBLIC": 3, "PARTNER": 2, "INTERNAL": 1}
        
        criticality = asset.get("criticality", "MEDIUM")
        exposure = asset.get("exposure", "INTERNAL")
        
        criticality_score = criticality_weights.get(criticality, 2) * 10
        exposure_score = exposure_weights.get(exposure, 1) * 10
        
        affected_software = asset.get("software", [])
        vulnerable_cves = []
        
        for software in affected_software:
            software_lower = software.lower()
            for cve_id, cve in self.cve_data.items():
                products = [p.lower() for p in cve.get("affected_products", [])]
                if any(software_lower in p for p in products):
                    vulnerable_cves.append({
                        "cve_id": cve_id,
                        "cvss_score": cve.get("cvss_score", 0),
                        "is_kev": cve.get("is_kev", False),
                        "base_risk": self.calculate_base_risk(cve_id)
                    })
        
        if vulnerable_cves:
            max_risk = max(v["base_risk"] for v in vulnerable_cves)
            avg_risk = sum(v["base_risk"] for v in vulnerable_cves) / len(vulnerable_cves)
            kev_count = sum(1 for v in vulnerable_cves if v["is_kev"])
        else:
            max_risk = 0
            avg_risk = 0
            kev_count = 0
        
        asset_risk = (
            (max_risk * 0.5) +
            (avg_risk * 0.2) +
            (criticality_score * 0.2) +
            (exposure_score * 0.1) +
            (kev_count * 5)
        )
        
        return {
            "asset_id": asset_id,
            "asset_name": asset.get("name", ""),
            "criticality": criticality,
            "exposure": exposure,
            "software_count": len(affected_software),
            "vulnerable_cves": len(vulnerable_cves),
            "kev_exploits": kev_count,
            "max_cve_risk": max_risk,
            "avg_cve_risk": round(avg_risk, 2),
            "total_risk_score": round(min(100, asset_risk), 2),
            "cves": sorted(vulnerable_cves, key=lambda x: x["base_risk"], reverse=True)[:10]
        }
    
    def prioritize_remediation(
        self,
        cve_list: List[str] = None,
        limit: int = 20
    ) -> List[Dict]:
        """Prioritize CVEs for remediation."""
        if cve_list is None:
            cve_list = list(self.cve_data.keys())
        
        prioritized = []
        
        for cve_id in cve_list:
            if cve_id not in self.cve_data:
                continue
            
            cve = self.cve_data[cve_id]
            
            base_risk = self.calculate_base_risk(cve_id)
            
            affected_assets = []
            affected_products = cve.get("affected_products", [])
            
            for asset_id, asset in self.asset_data.items():
                asset_software = [s.lower() for s in asset.get("software", [])]
                product_matches = [p.lower() for p in affected_products]
                
                for software in asset_software:
                    if any(software in p or p in software for p in product_matches):
                        affected_assets.append(asset_id)
                        break
            
            prioritized.append({
                "cve_id": cve_id,
                "description": cve.get("description", "")[:150],
                "cvss_score": cve.get("cvss_score", 0),
                "cvss_severity": cve.get("cvss_severity", "UNKNOWN"),
                "is_kev": cve.get("is_kev", False),
                "ransomware_use": cve.get("ransomware_use", "Unknown"),
                "affected_assets": affected_assets,
                "affected_assets_count": len(affected_assets),
                "base_risk_score": base_risk,
                "priority_rank": 0
            })
        
        prioritized.sort(key=lambda x: (
            x["is_kev"],
            x["base_risk_score"],
            x["affected_assets_count"]
        ), reverse=True)
        
        for i, item in enumerate(prioritized):
            item["priority_rank"] = i + 1
        
        return prioritized[:limit]
    
    def generate_risk_report(self) -> Dict[str, Any]:
        """Generate comprehensive risk report."""
        cves = list(self.cve_data.values())
        
        severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
        kev_count = 0
        ransomware_count = 0
        total_cvss = 0
        
        for cve in cves:
            severity = cve.get("cvss_severity", "UNKNOWN")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            
            if cve.get("is_kev"):
                kev_count += 1
            
            if cve.get("ransomware_use") in ["Active", "Extensive"]:
                ransomware_count += 1
            
            total_cvss += cve.get("cvss_score", 0)
        
        prioritized = self.prioritize_remediation(limit=10)
        
        asset_risks = {}
        for asset_id in self.asset_data:
            asset_risks[asset_id] = self.calculate_asset_risk(asset_id)
        
        return {
            "summary": {
                "total_cves": len(cves),
                "critical_count": severity_counts["CRITICAL"],
                "high_count": severity_counts["HIGH"],
                "kev_count": kev_count,
                "ransomware_count": ransomware_count,
                "avg_cvss": round(total_cvss / len(cves), 2) if cves else 0
            },
            "severity_distribution": severity_counts,
            "top_remediation_priorities": prioritized,
            "asset_risk_scores": asset_risks
        }


def main():
    """Test risk scoring."""
    logger.info("Testing Risk Scoring Engine...")
    
    scorer = RiskScorer()
    
    print("\n" + "="*60)
    print("RISK REPORT")
    print("="*60)
    
    report = scorer.generate_risk_report()
    
    print("\nSummary:")
    for key, value in report["summary"].items():
        print(f"  {key}: {value}")
    
    print("\nTop 5 Remediation Priorities:")
    for item in report["top_remediation_priorities"][:5]:
        print(f"\n  {item['priority_rank']}. {item['cve_id']}")
        print(f"     CVSS: {item['cvss_score']} ({item['cvss_severity']})")
        print(f"     Risk: {item['base_risk_score']}")
        print(f"     KEV: {'Yes' if item['is_kev'] else 'No'}")


if __name__ == "__main__":
    main()
