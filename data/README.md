# Data Directory

This directory contains CVE data and asset inventory.

## Data Sources

### 1. CISA Known Exploited Vulnerabilities (KEV)
- **URL:** cisa.gov/known-exploited-vulnerabilities-catalog
- **Description:** Vulnerabilities known to be actively exploited
- **Update Frequency:** Daily

### 2. NVD (National Vulnerability Database)
- **URL:** nvd.nist.gov
- **Description:** US government vulnerability database
- **Coverage:** 200,000+ CVEs

### 3. MITRE ATT&CK
- **URL:** attack.mitre.org
- **Description:** Adversary tactics and techniques

## Files

| File | Description |
|------|-------------|
| `all_cves.json` | Merged CVE dataset |
| `sample_cves.json` | Demo CVEs |
| `cisa_kev.json` | CISA KEV catalog |
| `nvd_recent_cves.json` | Recent NVD CVEs |
| `asset_inventory.json` | Sample asset data |

## Download

```bash
python data/download_cve_data.py
```

## Note

Data files are NOT committed to git (see .gitignore).
