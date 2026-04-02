"""
Graph Utility Functions for CVE Knowledge Graph
=============================================
"""

import networkx as nx
from typing import List, Dict, Tuple

def get_related_cves(kg_graph: nx.DiGraph, cve_id: str, depth: int = 2) -> List[str]:
    """
    Get CVEs related to the given CVE within a certain depth.
    
    Args:
        kg_graph: Knowledge graph
        cve_id: CVE ID
        depth: Traversal depth
        
    Returns:
        List of related CVE IDs
    """
    if not kg_graph.has_node(cve_id):
        return []
    
    related = set()
    queue = [(cve_id, 0)]
    visited = {cve_id}
    
    while queue:
        node, current_depth = queue.pop(0)
        
        if current_depth >= depth:
            continue
        
        for neighbor in kg_graph.neighbors(node):
            if neighbor not in visited:
                visited.add(neighbor)
                
                if kg_graph.nodes[neighbor].get("node_type") == "cve":
                    related.add(neighbor)
                else:
                    queue.append((neighbor, current_depth + 1))
    
    return list(related)

def find_attack_chain(kg_graph: nx.DiGraph, start_cve: str, target_asset: str) -> List[Dict]:
    """
    Find attack chain from CVE to asset.
    
    Args:
        kg_graph: Knowledge graph
        start_cve: Starting CVE
        target_asset: Target asset ID
        
    Returns:
        Attack chain as list of steps
    """
    if not kg_graph.has_node(start_cve) or not kg_graph.has_node(target_asset):
        return []
    
    try:
        path = nx.shortest_path(kg_graph, start_cve, target_asset)
        
        chain = []
        for i, node in enumerate(path):
            node_info = {
                "step": i + 1,
                "node_id": node,
                "node_type": kg_graph.nodes[node].get("node_type", "unknown")
            }
            
            if node_info["node_type"] == "cve":
                node_info["cvss_score"] = kg_graph.nodes[node].get("cvss_score", 0)
                node_info["description"] = kg_graph.nodes[node].get("description", "")[:100]
            
            chain.append(node_info)
        
        return chain
        
    except nx.NetworkXNoPath:
        return []

def calculate_asset_risk_score(kg_graph: nx.DiGraph, asset_id: str) -> Dict:
    """
    Calculate risk score for an asset based on connected CVEs.
    
    Args:
        kg_graph: Knowledge graph
        asset_id: Asset ID
        
    Returns:
        Risk score details
    """
    if not kg_graph.has_node(asset_id):
        return {"score": 0, "details": {}}
    
    asset_info = kg_graph.nodes[asset_id]
    criticality_weights = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    criticality = asset_info.get("criticality", "MEDIUM")
    criticality_weight = criticality_weights.get(criticality, 2)
    
    exposure_weights = {"EXTERNAL": 3, "PUBLIC": 2, "INTERNAL": 1}
    exposure = asset_info.get("exposure", "INTERNAL")
    exposure_weight = exposure_weights.get(exposure, 1)
    
    exposed_cves = list(kg_graph.neighbors(asset_id))
    cve_scores = []
    kev_count = 0
    
    for cve_id in exposed_cves:
        if kg_graph.nodes[cve_id].get("node_type") == "cve":
            cvss = kg_graph.nodes[cve_id].get("cvss_score", 0)
            is_kev = kg_graph.nodes[cve_id].get("is_kev", False)
            
            cve_scores.append({
                "cve_id": cve_id,
                "cvss_score": cvss,
                "is_kev": is_kev
            })
            
            if is_kev:
                kev_count += 1
    
    if not cve_scores:
        return {"score": 0, "details": {"cves": []}}
    
    max_cvss = max(c["cvss_score"] for c in cve_scores)
    avg_cvss = sum(c["cvss_score"] for c in cve_scores) / len(cve_scores)
    kev_ratio = kev_count / len(cve_scores)
    
    risk_score = (
        (max_cvss / 10 * 0.4) +
        (avg_cvss / 10 * 0.2) +
        (criticality_weight / 4 * 0.2) +
        (exposure_weight / 3 * 0.1) +
        (kev_ratio * 0.1)
    ) * 100
    
    return {
        "score": round(risk_score, 2),
        "max_cvss": max_cvss,
        "avg_cvss": round(avg_cvss, 2),
        "cve_count": len(cve_scores),
        "kev_count": kev_count,
        "criticality": criticality,
        "exposure": exposure,
        "cves": cve_scores
    }

def get_sector_vulnerabilities(kg_graph: nx.DiGraph, sector: str = None) -> Dict:
    """
    Get vulnerability summary for a sector or all.
    
    Args:
        kg_graph: Knowledge graph
        sector: Optional sector filter
        
    Returns:
        Vulnerability summary
    """
    cves = [n for n in kg_graph.nodes() 
            if kg_graph.nodes[n].get("node_type") == "cve"]
    
    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0}
    kev_count = 0
    total_cvss = 0
    
    for cve_id in cves:
        severity = kg_graph.nodes[cve_id].get("cvss_severity", "UNKNOWN")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        if kg_graph.nodes[cve_id].get("is_kev"):
            kev_count += 1
        
        total_cvss += kg_graph.nodes[cve_id].get("cvss_score", 0)
    
    avg_cvss = total_cvss / len(cves) if cves else 0
    
    return {
        "total_cves": len(cves),
        "severity_distribution": severity_counts,
        "kev_count": kev_count,
        "avg_cvss": round(avg_cvss, 2),
        "critical_count": severity_counts.get("CRITICAL", 0)
    }
