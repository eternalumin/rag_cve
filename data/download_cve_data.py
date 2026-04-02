"""
CVE Data Download Script
=======================

Downloads CVE data from public sources:
1. NVD (National Vulnerability Database)
2. CISA Known Exploited Vulnerabilities (KEV)
3. MITRE ATT&CK Framework

All free, public data sources.
"""

import os
import json
import logging
from pathlib import Path
from typing import Dict, List, Any
import time

import requests
from tqdm import tqdm

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).parent
RAW_DIR = DATA_DIR / "raw"
RAW_DIR.mkdir(exist_ok=True)

NVD_API_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MITRE_ATTACK_URL = "https://attack.mitre.org/docs/stix/enterprise-attack.json"

def download_cisa_kev() -> List[Dict]:
    """
    Download CISA Known Exploited Vulnerabilities catalog.
    """
    logger.info("Downloading CISA KEV catalog...")
    
    try:
        response = requests.get(CISA_KEV_URL, timeout=60)
        response.raise_for_status()
        data = response.json()
        
        vulnerabilities = data.get("vulnerabilities", [])
        
        cve_list = []
        for vuln in vulnerabilities:
            cve = vuln.get("cve", {})
            cve_list.append({
                "cve_id": cve.get("cve_ID", ""),
                "vendor_project": cve.get("vendorProject", ""),
                "product": cve.get("product", ""),
                "vulnerability_name": cve.get("vulnerabilityName", ""),
                "date_added": cve.get("dateAdded", ""),
                "short_description": cve.get("shortDescription", ""),
                "required_action": cve.get("requiredAction", ""),
                "due_date": cve.get("dueDate", ""),
                "known_ransomware_campaign_use": cve.get("knownRansomwareCampaignUse", ""),
                "notes": cve.get("notes", ""),
                "is_kev": True
            })
        
        output_path = RAW_DIR / "cisa_kev.json"
        with open(output_path, "w") as f:
            json.dump(cve_list, f, indent=2)
        
        logger.info(f"Downloaded {len(cve_list)} CVEs from CISA KEV")
        return cve_list
        
    except Exception as e:
        logger.error(f"Error downloading CISA KEV: {e}")
        return []

def download_nvd_cves(recent_days: int = 90, max_results: int = 1000) -> List[Dict]:
    """
    Download recent CVEs from NVD.
    
    Args:
        recent_days: Download CVEs from last N days
        max_results: Maximum number of results
    """
    logger.info(f"Downloading recent CVEs from NVD (last {recent_days} days)...")
    
    try:
        params = {
            "resultsPerPage": min(max_results, 100),
            "pubStartDate": f"{(time.time() - recent_days * 86400) * 1000:.0f}"
        }
        
        all_cves = []
        start_index = 0
        
        while start_index < max_results:
            params["startIndex"] = start_index
            response = requests.get(NVD_API_BASE, params=params, timeout=60)
            response.raise_for_status()
            data = response.json()
            
            vulns = data.get("vulnerabilities", [])
            if not vulns:
                break
            
            for vuln in vulns:
                cve_data = vuln.get("cve", {})
                
                cve_id = cve_data.get("id", "")
                descriptions = cve_data.get("descriptions", [])
                description = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
                
                metrics = cve_data.get("metrics", {})
                cvss_v3 = metrics.get("cvssMetricV31", [{}])[0].get("cvssData", {})
                cvss_v2 = metrics.get("cvssMetricV2", [{}])[0].get("cvssData", {})
                
                cvss_score = cvss_v3.get("baseScore", cvss_v2.get("baseScore", 0))
                cvss_severity = cvss_v3.get("baseSeverity", cvss_v2.get("baseSeverity", "UNKNOWN"))
                
                cpe = cve_data.get("configurations", [])
                affected_products = []
                for config in cpe:
                    for node in config.get("nodes", []):
                        for cpe_match in node.get("cpeMatch", []):
                            if cpe_match.get("vulnerable"):
                                affected_products.append(cpe_match.get("criteria", ""))
                
                cve_entry = {
                    "cve_id": cve_id,
                    "description": description,
                    "cvss_score": cvss_score,
                    "cvss_severity": cvss_severity,
                    "published": cve_data.get("published", ""),
                    "last_modified": cve_data.get("lastModified", ""),
                    "references": [ref.get("url", "") for ref in cve_data.get("references", [])[:5]],
                    "affected_products": affected_products[:10],
                    "is_kev": False
                }
                all_cves.append(cve_entry)
            
            start_index += 100
            time.sleep(1)
            
            if len(vulns) < 100:
                break
        
        output_path = RAW_DIR / "nvd_recent_cves.json"
        with open(output_path, "w") as f:
            json.dump(all_cves, f, indent=2)
        
        logger.info(f"Downloaded {len(all_cves)} CVEs from NVD")
        return all_cves
        
    except Exception as e:
        logger.error(f"Error downloading NVD CVEs: {e}")
        return []

def download_sample_cve_data() -> List[Dict]:
    """
    Create sample CVE data for demonstration.
    Includes known vulnerabilities with full details.
    """
    logger.info("Creating sample CVE dataset...")
    
    sample_cves = [
        {
            "cve_id": "CVE-2024-21762",
            "description": "FortiOS SSL-VPN buffer overflow vulnerability allowing remote code execution",
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
            "affected_products": ["FortiOS", "FortiGate SSL-VPN"],
            "is_kev": True,
            "ransomware_use": "Active",
            "attack_patterns": ["T1190", "T1133"],
            "mitre_tactics": ["Initial Access", "Persistence"]
        },
        {
            "cve_id": "CVE-2024-3400",
            "description": "Palo Alto Networks PAN-OS command injection in GlobalProtect gateway",
            "cvss_score": 10.0,
            "cvss_severity": "CRITICAL",
            "affected_products": ["Palo Alto PAN-OS"],
            "is_kev": True,
            "ransomware_use": "Active",
            "attack_patterns": ["T1059", "T1068"],
            "mitre_tactics": ["Execution", "Privilege Escalation"]
        },
        {
            "cve_id": "CVE-2023-46805",
            "description": "Ivanti Connect Secure authentication bypass vulnerability",
            "cvss_score": 9.0,
            "cvss_severity": "CRITICAL",
            "affected_products": ["Ivanti Connect Secure", "Ivanti Policy Secure"],
            "is_kev": True,
            "ransomware_use": "Active",
            "attack_patterns": ["T1078", "T1484"],
            "mitre_tactics": ["Defense Evasion", "Persistence"]
        },
        {
            "cve_id": "CVE-2024-0012",
            "description": "Palo Alto Networks PAN-OS management web interface vulnerability",
            "cvss_score": 7.8,
            "cvss_severity": "HIGH",
            "affected_products": ["Palo Alto PAN-OS"],
            "is_kev": True,
            "ransomware_use": "Suspected",
            "attack_patterns": ["T1133"],
            "mitre_tactics": ["Initial Access", "Persistence"]
        },
        {
            "cve_id": "CVE-2022-22965",
            "description": "Spring Framework remote code execution (Log4Shell-like vulnerability)",
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
            "affected_products": ["Spring Framework", "Java applications"],
            "is_kev": True,
            "ransomware_use": "Extensive",
            "attack_patterns": ["T1190", "T1055"],
            "mitre_tactics": ["Initial Access", "Execution"]
        },
        {
            "cve_id": "CVE-2021-44228",
            "description": "Apache Log4j2 remote code execution (Log4Shell)",
            "cvss_score": 10.0,
            "cvss_severity": "CRITICAL",
            "affected_products": ["Apache Log4j 2.x"],
            "is_kev": True,
            "ransomware_use": "Extensive",
            "attack_patterns": ["T1190", "T1059", "T1547"],
            "mitre_tactics": ["Initial Access", "Execution", "Persistence"]
        },
        {
            "cve_id": "CVE-2024-27198",
            "description": "TeamCity authentication bypass allowing admin account creation",
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
            "affected_products": ["JetBrains TeamCity"],
            "is_kev": True,
            "ransomware_use": "Active",
            "attack_patterns": ["T1078", "T1505"],
            "mitre_tactics": ["Persistence", "Defense Evasion"]
        },
        {
            "cve_id": "CVE-2023-42793",
            "description": "JetBrains TeamCity server RCE vulnerability",
            "cvss_score": 9.8,
            "cvss_severity": "CRITICAL",
            "affected_products": ["JetBrains TeamCity"],
            "is_kev": True,
            "ransomware_use": "Active",
            "attack_patterns": ["T1190", "T0866"],
            "mitre_tactics": ["Initial Access", "Impact"]
        },
        {
            "cve_id": "CVE-2024-20353",
            "description": "Cisco ASA and FTD denial of service vulnerability",
            "cvss_score": 8.6,
            "cvss_severity": "HIGH",
            "affected_products": ["Cisco ASA", "Cisco Firepower"],
            "is_kev": False,
            "ransomware_use": "Unknown",
            "attack_patterns": ["T1499"],
            "mitre_tactics": ["Endpoint Denial of Service"]
        },
        {
            "cve_id": "CVE-2024-1709",
            "description": "ConnectWise ScreenConnect authentication bypass",
            "cvss_score": 10.0,
            "cvss_severity": "CRITICAL",
            "affected_products": ["ConnectWise ScreenConnect"],
            "is_kev": True,
            "ransomware_use": "Active",
            "attack_patterns": ["T1078", "T1133"],
            "mitre_tactics": ["Initial Access", "Persistence"]
        }
    ]
    
    output_path = RAW_DIR / "sample_cves.json"
    with open(output_path, "w") as f:
        json.dump(sample_cves, f, indent=2)
    
    logger.info(f"Created {len(sample_cves)} sample CVEs")
    return sample_cves

def create_asset_inventory() -> List[Dict]:
    """
    Create sample asset inventory for risk assessment.
    """
    logger.info("Creating sample asset inventory...")
    
    assets = [
        {
            "asset_id": "WEB-001",
            "name": "Public Web Server",
            "type": "Server",
            "os": "Ubuntu 22.04",
            "software": ["Apache 2.4", "PHP 8.1"],
            "criticality": "HIGH",
            "department": "IT",
            "exposure": "PUBLIC"
        },
        {
            "asset_id": "FW-001",
            "name": "Perimeter Firewall",
            "type": "Firewall",
            "os": "Palo Alto PAN-OS 10.2",
            "software": [],
            "criticality": "CRITICAL",
            "department": "Security",
            "exposure": "EXTERNAL"
        },
        {
            "asset_id": "VPN-001",
            "name": "SSL VPN Gateway",
            "type": "VPN",
            "os": "FortiOS 7.4",
            "software": ["FortiGate SSL-VPN"],
            "criticality": "HIGH",
            "department": "IT",
            "exposure": "EXTERNAL"
        },
        {
            "asset_id": "DB-001",
            "name": "Customer Database",
            "type": "Database",
            "os": "CentOS 8",
            "software": ["PostgreSQL 14"],
            "criticality": "CRITICAL",
            "department": "Data",
            "exposure": "INTERNAL"
        },
        {
            "asset_id": "DEV-001",
            "name": "CI/CD Server",
            "type": "Server",
            "os": "Ubuntu 20.04",
            "software": ["TeamCity 2023.11", "Docker"],
            "criticality": "MEDIUM",
            "department": "Development",
            "exposure": "INTERNAL"
        },
        {
            "asset_id": "APP-001",
            "name": "Java Web Application",
            "type": "Application",
            "os": "Windows Server 2022",
            "software": ["Java 17", "Spring Boot 3.2", "Log4j 2.20"],
            "criticality": "HIGH",
            "department": "Development",
            "exposure": "PUBLIC"
        }
    ]
    
    output_path = RAW_DIR / "asset_inventory.json"
    with open(output_path, "w") as f:
        json.dump(assets, f, indent=2)
    
    logger.info(f"Created {len(assets)} sample assets")
    return assets

def merge_all_data() -> List[Dict]:
    """
    Merge all CVE data into a unified dataset.
    """
    logger.info("Merging all CVE data...")
    
    all_cves = []
    
    for filename in ["sample_cves.json", "cisa_kev.json", "nvd_recent_cves.json"]:
        filepath = RAW_DIR / filename
        if filepath.exists():
            with open(filepath, "r") as f:
                data = json.load(f)
                all_cves.extend(data)
                logger.info(f"Added {len(data)} CVEs from {filename}")
    
    seen = set()
    unique_cves = []
    for cve in all_cves:
        cve_id = cve.get("cve_id", "")
        if cve_id and cve_id not in seen:
            seen.add(cve_id)
            unique_cves.append(cve)
    
    output_path = DATA_DIR / "all_cves.json"
    with open(output_path, "w") as f:
        json.dump(unique_cves, f, indent=2)
    
    logger.info(f"Merged {len(unique_cves)} unique CVEs")
    return unique_cves

def main():
    """Main download function."""
    logger.info("=" * 60)
    logger.info("CVE-RAG Data Download")
    logger.info("=" * 60)
    
    logger.info("\n--- Step 1: Sample CVE Data ---")
    sample_cves = download_sample_cve_data()
    
    logger.info("\n--- Step 2: CISA KEV ---")
    cisa_kev = download_cisa_kev()
    
    logger.info("\n--- Step 3: NVD Recent CVEs ---")
    nvd_cves = download_nvd_cves(recent_days=90, max_results=200)
    
    logger.info("\n--- Step 4: Asset Inventory ---")
    assets = create_asset_inventory()
    
    logger.info("\n--- Step 5: Merge All Data ---")
    all_cves = merge_all_data()
    
    logger.info("\n" + "=" * 60)
    logger.info("DOWNLOAD COMPLETE")
    logger.info("=" * 60)
    logger.info(f"Total CVEs: {len(all_cves)}")
    logger.info(f"Assets: {len(assets)}")
    logger.info(f"Data saved to: {DATA_DIR / 'all_cves.json'}")

if __name__ == "__main__":
    main()
