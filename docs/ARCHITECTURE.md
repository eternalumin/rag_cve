# Architecture

## System Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                    User Query (Natural Language)                   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                  Hybrid RAG Retrieval Layer                        │
│  ┌─────────────────────┐       ┌─────────────────────┐            │
│  │   Vector Search     │       │  Graph Traversal    │            │
│  │   (ChromaDB)        │       │  (NetworkX)         │            │
│  │   Semantic similarity│      │  Relationships     │            │
│  └─────────────────────┘       └─────────────────────┘            │
│                              │                                     │
│                              ▼                                     │
│              ┌─────────────────────────────┐                       │
│              │  Reciprocal Rank Fusion     │                       │
│              │  Combine & Re-rank Results  │                       │
│              └─────────────────────────────┘                       │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                   Risk Scoring Engine                              │
│  ├── CVSS Score (40%)                                            │
│  ├── Exploitability - KEV (30%)                                  │
│  ├── Ransomware Use (20%)                                         │
│  └── Asset Context (10%)                                          │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                      Results Output                                │
│  ├── Prioritized CVE List                                        │
│  ├── Risk Scores                                                 │
│  └── Remediation Recommendations                                  │
└─────────────────────────────────────────────────────────────────┘
```

## Components

### 1. Data Layer
- CVE data from NVD, CISA KEV
- MITRE ATT&CK techniques
- Asset inventory

### 2. Knowledge Graph
- NetworkX-based graph
- CVE → Product → Asset relationships
- MITRE tactics and techniques

### 3. Vector Store
- ChromaDB for embeddings
- all-MiniLM-L6-v2 for encoding
- Semantic search capability

### 4. Retrieval
- Hybrid: Vector + Graph
- Reciprocal Rank Fusion
- Relevance scoring

### 5. Risk Engine
- CVSS-based scoring
- KEV weighting
- Asset exposure context

## Data Flow

1. User submits natural language query
2. Query embedded using sentence-transformers
3. Parallel vector and graph search
4. Results fused using RRF
5. Risk scores calculated
6. Prioritized results returned
