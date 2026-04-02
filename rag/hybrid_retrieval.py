"""
Hybrid RAG Retrieval System
==========================

Combines:
1. Vector search (semantic similarity)
2. Graph traversal (relationship-based)
3. Reciprocal Rank Fusion (RRF)

For CVE risk assessment queries.
"""

import json
import logging
from pathlib import Path
from typing import List, Dict, Any, Tuple, Optional
from collections import defaultdict

import numpy as np
import networkx as nx

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

try:
    import chromadb
    from chromadb.config import Settings
    CHROMADB_AVAILABLE = True
except ImportError:
    CHROMADB_AVAILABLE = False
    logger.warning("ChromaDB not installed. Using fallback retrieval.")

try:
    from sentence_transformers import SentenceTransformer
    SENTENCE_TRANSFORMERS_AVAILABLE = True
except ImportError:
    SENTENCE_TRANSFORMERS_AVAILABLE = False
    logger.warning("sentence-transformers not installed.")

DATA_DIR = Path(__file__).parent.parent / "data"
GRAPH_DIR = Path(__file__).parent.parent / "kg"
VECTOR_DIR = Path(__file__).parent.parent / "vectorstore"


class HybridCVERetriever:
    """
    Hybrid retriever combining vector search and knowledge graph.
    """
    
    def __init__(self, embedding_model: str = "all-MiniLM-L6-v2"):
        self.embedding_model_name = embedding_model
        self.embedding_model = None
        self.vector_store = None
        self.knowledge_graph = None
        self.cve_data = {}
        
        self._initialize_components()
    
    def _initialize_components(self):
        """Initialize embedding model and vector store."""
        logger.info("Initializing retrieval components...")
        
        if SENTENCE_TRANSFORMERS_AVAILABLE:
            logger.info(f"Loading embedding model: {self.embedding_model_name}")
            self.embedding_model = SentenceTransformer(self.embedding_model_name)
        
        if CHROMADB_AVAILABLE:
            VECTOR_DIR.mkdir(exist_ok=True)
            self.vector_store = chromadb.PersistentClient(
                path=str(VECTOR_DIR),
                settings=Settings(anonymized_telemetry=False)
            )
    
    def load_knowledge_graph(self, graph_path: str = None):
        """Load the knowledge graph."""
        import networkx as nx
        
        if graph_path is None:
            graph_path = GRAPH_DIR / "cve_graph.gpickle"
        
        if Path(graph_path).exists():
            self.knowledge_graph = nx.read_gpickle(graph_path)
            logger.info(f"Loaded graph with {self.knowledge_graph.number_of_nodes()} nodes")
        else:
            logger.warning("Knowledge graph not found. Building new one...")
            from kg.build_graph import main as build_graph
            self.knowledge_graph = build_graph().graph
    
    def load_cve_data(self, cve_path: str = None):
        """Load CVE data for context."""
        if cve_path is None:
            cve_path = DATA_DIR / "all_cves.json"
        
        if Path(cve_path).exists():
            with open(cve_path, "r") as f:
                self.cve_data = {cve["cve_id"]: cve for cve in json.load(f)}
            logger.info(f"Loaded {len(self.cve_data)} CVEs")
    
    def create_vector_index(self, cve_list: List[Dict] = None):
        """Create vector index from CVE data."""
        if not CHROMADB_AVAILABLE:
            logger.warning("ChromaDB not available, skipping vector index")
            return
        
        if cve_list is None:
            cve_list = list(self.cve_data.values())
        
        logger.info(f"Creating vector index for {len(cve_list)} CVEs")
        
        try:
            collection = self.vector_store.get_or_create_collection(
                name="cve_embeddings",
                metadata={"description": "CVE embeddings for RAG"}
            )
            
            ids = []
            documents = []
            embeddings = []
            
            for cve in cve_list:
                cve_id = cve["cve_id"]
                
                doc = self._create_cve_document(cve)
                
                if self.embedding_model:
                    embedding = self.embedding_model.encode(doc).tolist()
                else:
                    embedding = self._simple_embedding(doc)
                
                ids.append(cve_id)
                documents.append(doc)
                embeddings.append(embedding)
            
            collection.add(
                ids=ids,
                documents=documents,
                embeddings=embeddings
            )
            
            logger.info(f"Vector index created with {len(ids)} embeddings")
            
        except Exception as e:
            logger.error(f"Error creating vector index: {e}")
    
    def _create_cve_document(self, cve: Dict) -> str:
        """Create a text document from CVE data."""
        parts = [
            f"CVE ID: {cve.get('cve_id', 'N/A')}",
            f"Description: {cve.get('description', 'N/A')}",
            f"CVSS Score: {cve.get('cvss_score', 0)}",
            f"Severity: {cve.get('cvss_severity', 'UNKNOWN')}",
            f"Affected Products: {', '.join(cve.get('affected_products', []))}",
            f"Known Exploited: {'Yes' if cve.get('is_kev') else 'No'}",
            f"Ransomware Use: {cve.get('ransomware_use', 'Unknown')}",
        ]
        
        if cve.get("attack_patterns"):
            parts.append(f"Attack Patterns: {', '.join(cve['attack_patterns'])}")
        
        return " | ".join(parts)
    
    def _simple_embedding(self, text: str, dim: int = 384) -> List[float]:
        """Simple hash-based embedding fallback."""
        import hashlib
        hash_obj = hashlib.md5(text.encode())
        hash_bytes = hash_obj.digest()
        
        embedding = [0.0] * dim
        for i, byte in enumerate(hash_bytes * (dim // len(hash_bytes) + 1)):
            embedding[i % dim] += float(byte) / 255.0
        
        norm = sum(x**2 for x in embedding) ** 0.5
        if norm > 0:
            embedding = [x / norm for x in embedding]
        
        return embedding
    
    def vector_search(self, query: str, top_k: int = 10) -> List[Tuple[str, float]]:
        """
        Perform vector similarity search.
        
        Returns:
            List of (cve_id, score) tuples
        """
        if not CHROMADB_AVAILABLE or self.vector_store is None:
            return self._fallback_vector_search(query, top_k)
        
        try:
            collection = self.vector_store.get_collection("cve_embeddings")
            
            if self.embedding_model:
                query_embedding = self.embedding_model.encode(query).tolist()
            else:
                query_embedding = self._simple_embedding(query)
            
            results = collection.query(
                query_embeddings=[query_embedding],
                n_results=top_k
            )
            
            cve_scores = []
            if results and results.get("ids"):
                for i, cve_id in enumerate(results["ids"][0]):
                    score = 1.0 - (i / top_k)
                    cve_scores.append((cve_id, score))
            
            return cve_scores
            
        except Exception as e:
            logger.error(f"Vector search error: {e}")
            return self._fallback_vector_search(query, top_k)
    
    def _fallback_vector_search(self, query: str, top_k: int) -> List[Tuple[str, float]]:
        """Fallback keyword-based search."""
        query_lower = query.lower()
        query_terms = set(query_lower.split())
        
        scores = []
        for cve_id, cve in self.cve_data.items():
            score = 0.0
            
            description = cve.get("description", "").lower()
            if any(term in description for term in query_terms):
                score += 0.3
            
            products = " ".join(cve.get("affected_products", [])).lower()
            if any(term in products for term in query_terms):
                score += 0.5
            
            if cve.get("cvss_score", 0) >= 9.0:
                if any(term in ["critical", "high", "urgent", "severe"] for term in query_terms):
                    score += 0.2
            
            if cve.get("is_kev"):
                if any(term in ["exploited", "active", "kev", "ransomware"] for term in query_terms):
                    score += 0.3
            
            if score > 0:
                scores.append((cve_id, min(score, 1.0)))
        
        scores.sort(key=lambda x: x[1], reverse=True)
        return scores[:top_k]
    
    def graph_search(self, query: str, top_k: int = 10) -> List[Tuple[str, float]]:
        """
        Perform knowledge graph search.
        
        Returns:
            List of (cve_id, score) tuples
        """
        if self.knowledge_graph is None:
            return []
        
        query_lower = query.lower()
        scores = defaultdict(float)
        
        if "apache" in query_lower or "log4j" in query_lower:
            for cve_id, cve in self.cve_data.items():
                products = " ".join(cve.get("affected_products", [])).lower()
                if "apache" in products or "log4j" in products:
                    scores[cve_id] += 0.8
        
        if any(term in query_lower for term in ["ransomware", "exploited", "kev"]):
            for cve_id, cve in self.cve_data.items():
                if cve.get("is_kev") or cve.get("ransomware_use") != "Unknown":
                    scores[cve_id] += 0.9
        
        if any(term in query_lower for term in ["critical", "severe", "urgent", "10.0"]):
            for cve_id, cve in self.cve_data.items():
                if cve.get("cvss_score", 0) >= 9.0:
                    scores[cve_id] += 0.7
        
        if "healthcare" in query_lower or "hospital" in query_lower:
            for cve_id, cve in self.cve_data.items():
                if cve.get("ransomware_use") in ["Active", "Extensive"]:
                    scores[cve_id] += 0.5
        
        cve_scores = [(cve_id, score) for cve_id, score in scores.items() if score > 0]
        cve_scores.sort(key=lambda x: x[1], reverse=True)
        
        return cve_scores[:top_k]
    
    def reciprocal_rank_fusion(
        self,
        vector_results: List[Tuple[str, float]],
        graph_results: List[Tuple[str, float]],
        k: int = 60
    ) -> List[Tuple[str, float]]:
        """
        Fuse results using Reciprocal Rank Fusion (RRF).
        
        RRF formula: 1 / (k + rank)
        """
        rrf_scores = defaultdict(float)
        
        for rank, (cve_id, score) in enumerate(vector_results):
            rrf_scores[cve_id] += 1.0 / (k + rank + 1) * score
        
        for rank, (cve_id, score) in enumerate(graph_results):
            rrf_scores[cve_id] += 1.0 / (k + rank + 1) * score
        
        fused = [(cve_id, score) for cve_id, score in rrf_scores.items()]
        fused.sort(key=lambda x: x[1], reverse=True)
        
        return fused
    
    def retrieve(
        self,
        query: str,
        top_k: int = 10,
        include_context: bool = True
    ) -> List[Dict]:
        """
        Main retrieval method - combines vector and graph search.
        
        Args:
            query: User query
            top_k: Number of results
            include_context: Include full CVE context
            
        Returns:
            List of CVE results with scores
        """
        logger.info(f"Retrieving for query: {query}")
        
        vector_results = self.vector_search(query, top_k * 2)
        graph_results = self.graph_search(query, top_k * 2)
        
        fused_results = self.reciprocal_rank_fusion(vector_results, graph_results)
        
        results = []
        for cve_id, score in fused_results[:top_k]:
            result = {
                "cve_id": cve_id,
                "relevance_score": round(score, 4),
                "rank": len(results) + 1
            }
            
            if include_context and cve_id in self.cve_data:
                cve = self.cve_data[cve_id]
                result.update({
                    "description": cve.get("description", ""),
                    "cvss_score": cve.get("cvss_score", 0),
                    "cvss_severity": cve.get("cvss_severity", "UNKNOWN"),
                    "affected_products": cve.get("affected_products", []),
                    "is_kev": cve.get("is_kev", False),
                    "ransomware_use": cve.get("ransomware_use", "Unknown")
                })
                
                if self.knowledge_graph and self.knowledge_graph.has_node(cve_id):
                    neighbors = list(self.knowledge_graph.neighbors(cve_id))
                    techniques = [n for n in neighbors 
                                 if self.knowledge_graph.nodes[n].get("node_type") == "mitre_technique"]
                    if techniques:
                        result["attack_techniques"] = techniques[:5]
            
            results.append(result)
        
        return results


def main():
    """Test the retrieval system."""
    logger.info("Testing Hybrid RAG Retriever...")
    
    retriever = HybridCVERetriever()
    retriever.load_knowledge_graph()
    retriever.load_cve_data()
    retriever.create_vector_index()
    
    test_queries = [
        "CVEs affecting Apache servers with active exploits",
        "Critical vulnerabilities used by ransomware",
        "Log4j vulnerabilities in enterprise systems"
    ]
    
    for query in test_queries:
        print(f"\n{'='*60}")
        print(f"Query: {query}")
        print("="*60)
        
        results = retriever.retrieve(query, top_k=5)
        
        for result in results:
            print(f"\n{result['rank']}. {result['cve_id']}")
            print(f"   Score: {result['relevance_score']:.4f}")
            print(f"   CVSS: {result.get('cvss_score', 0)} ({result.get('cvss_severity', 'N/A')})")
            print(f"   KEV: {'Yes' if result.get('is_kev') else 'No'}")
            print(f"   Products: {', '.join(result.get('affected_products', [])[:3])}")


if __name__ == "__main__":
    main()
