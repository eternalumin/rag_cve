"""
Gradio Demo for CVE Risk Prioritization
======================================

Interactive web interface for CVE-RAG system.

Usage:
    python demo/gradio_app.py
"""

import os
import sys
from pathlib import Path

import gradio as gr

sys.path.insert(0, str(Path(__file__).parent.parent))

from rag.hybrid_retrieval import HybridCVERetriever
from inference.risk_scoring import RiskScorer

retriever = None
scorer = None

def initialize_models():
    """Initialize models lazily."""
    global retriever, scorer
    
    if retriever is None:
        retriever = HybridCVERetriever()
        try:
            retriever.load_knowledge_graph()
            retriever.load_cve_data()
            retriever.create_vector_index()
        except Exception as e:
            print(f"Warning: Could not fully load retriever: {e}")
    
    if scorer is None:
        scorer = RiskScorer()
    
    return retriever, scorer

def query_cves(query: str, top_k: int = 10):
    """Query CVEs using hybrid RAG."""
    retriever, _ = initialize_models()
    
    if retriever is None:
        return "Error: RAG system not initialized. Run data download first."
    
    results = retriever.retrieve(query, top_k=top_k)
    
    if not results:
        return "No results found. Try a different query."
    
    output = f"## Top {len(results)} Results for: '{query}'\n\n"
    
    for result in results:
        output += f"---\n\n"
        output += f"### {result['rank']}. {result['cve_id']}\n\n"
        output += f"**Relevance Score:** {result['relevance_score']:.2%}\n\n"
        output += f"**CVSS Score:** {result.get('cvss_score', 0)} ({result.get('cvss_severity', 'N/A')})\n\n"
        output += f"**CISA KEV:** {'Yes ⚠️' if result.get('is_kev') else 'No'}\n\n"
        output += f"**Ransomware Use:** {result.get('ransomware_use', 'Unknown')}\n\n"
        
        products = result.get('affected_products', [])
        if products:
            output += f"**Affected Products:** {', '.join(products[:5])}\n\n"
        
        description = result.get('description', '')
        if description:
            output += f"**Description:** {description[:200]}...\n\n"
    
    return output

def get_risk_report():
    """Generate and display risk report."""
    _, scorer = initialize_models()
    
    if scorer is None:
        return "Error: Risk scorer not initialized."
    
    report = scorer.generate_risk_report()
    
    summary = report["summary"]
    
    output = "## CVE Risk Report\n\n"
    output += "### Summary Statistics\n\n"
    output += f"| Metric | Value |\n"
    output += f"|--------|-------|\n"
    output += f"| Total CVEs | {summary['total_cves']} |\n"
    output += f"| Critical Severity | {summary['critical_count']} |\n"
    output += f"| High Severity | {summary['high_count']} |\n"
    output += f"| CISA KEV | {summary['kev_count']} |\n"
    output += f"| Ransomware Active | {summary['ransomware_count']} |\n"
    output += f"| Average CVSS | {summary['avg_cvss']} |\n"
    
    output += "\n### Top 10 Remediation Priorities\n\n"
    output += f"| Rank | CVE | CVSS | KEV | Risk Score |\n"
    output += f"|------|-----|------|-----|------------|\n"
    
    for item in report["top_remediation_priorities"][:10]:
        kev = "⚠️" if item["is_kev"] else "No"
        output += f"| {item['priority_rank']} | {item['cve_id']} | {item['cvss_score']} | {kev} | {item['base_risk_score']} |\n"
    
    return output

def prioritize_assets():
    """Show asset risk prioritization."""
    _, scorer = initialize_models()
    
    if scorer is None:
        return "Error: Risk scorer not initialized."
    
    report = scorer.generate_risk_report()
    asset_risks = report.get("asset_risk_scores", {})
    
    output = "## Asset Risk Prioritization\n\n"
    output += "| Asset | Criticality | Exposure | Vulnerabilities | Risk Score |\n"
    output += "|-------|-------------|----------|-----------------|------------|\n"
    
    sorted_assets = sorted(
        asset_risks.items(),
        key=lambda x: x[1].get("total_risk_score", 0),
        reverse=True
    )
    
    for asset_id, risk in sorted_assets[:10]:
        output += f"| {risk.get('asset_name', asset_id)} | {risk.get('criticality', 'N/A')} | {risk.get('exposure', 'N/A')} | {risk.get('vulnerable_cves', 0)} | {risk.get('total_risk_score', 0)} |\n"
    
    return output

def create_demo():
    """Create Gradio interface."""
    with gr.Blocks(
        title="CVE Risk Prioritization",
        theme=gr.themes.Soft(primary_hue="red", secondary_hue="orange")
    ) as demo:
        gr.Markdown("""
        # 🔐 CVE Risk Prioritization with Hybrid RAG
        
        ### AI-Powered Cybersecurity: CVE → Asset → Business Impact
        
        ---
        
        **Features:**
        - 🔍 Hybrid RAG search (Vector + Knowledge Graph)
        - 📊 CVE Risk Scoring
        - 🏢 Asset Risk Assessment
        - 🎯 Remediation Prioritization
        
        ---
        """)
        
        with gr.Tabs():
            with gr.TabItem("🔍 CVE Search"):
                gr.Markdown("### Query CVEs using natural language")
                
                with gr.Row():
                    with gr.Column(scale=3):
                        query_input = gr.Textbox(
                            label="Search Query",
                            placeholder="e.g., CVEs affecting Apache servers with active exploits",
                            lines=2
                        )
                        top_k = gr.Slider(1, 20, value=10, label="Number of Results")
                        search_btn = gr.Button("🔍 Search", variant="primary")
                    
                    with gr.Column(scale=7):
                        search_output = gr.Markdown("Results will appear here...")
                
                gr.Examples(
                    examples=[
                        ["CVEs affecting Apache servers with active exploits", 10],
                        ["Critical vulnerabilities used by ransomware groups", 10],
                        ["Log4j vulnerabilities in enterprise Java applications", 10],
                        ["VPN vulnerabilities from CISA KEV catalog", 10],
                        ["Remote code execution vulnerabilities with CVSS 9+", 10]
                    ],
                    inputs=[query_input, top_k]
                )
                
                search_btn.click(
                    fn=query_cves,
                    inputs=[query_input, top_k],
                    outputs=search_output
                )
            
            with gr.TabItem("📊 Risk Report"):
                gr.Markdown("### CVE Risk Assessment Report")
                
                report_btn = gr.Button("📊 Generate Risk Report", variant="primary")
                report_output = gr.Markdown("Click to generate report...")
                
                report_btn.click(
                    fn=get_risk_report,
                    inputs=[],
                    outputs=report_output
                )
            
            with gr.TabItem("🏢 Asset Risks"):
                gr.Markdown("### Asset Vulnerability Assessment")
                
                asset_btn = gr.Button("🏢 View Asset Risks", variant="primary")
                asset_output = gr.Markdown("Click to view...")
                
                asset_btn.click(
                    fn=prioritize_assets,
                    inputs=[],
                    outputs=asset_output
                )
        
        gr.Markdown("""
        ---
        
        ### 💡 Example Queries
        
        | Query | Description |
        |-------|-------------|
        | "Apache Log4j vulnerabilities" | Find Log4j related CVEs |
        | "CISA KEV ransomware" | Known exploited by ransomware |
        | "CVSS 9+ remote code execution" | Critical RCE vulnerabilities |
        | "Healthcare sector threats" | Threats targeting healthcare |
        
        ---
        
        ### ⚠️ Disclaimer
        
        This tool is for research and security operations support.
        Always verify with official CVE databases.
        
        ---
        
        *Built with 🔐 NetworkX + ChromaDB + Gradio*
        """)
    
    return demo

def main():
    """Launch demo."""
    print("=" * 60)
    print("CVE Risk Prioritization - Gradio Demo")
    print("=" * 60)
    print("\nStarting demo...")
    print("Open: http://localhost:7860")
    print("=" * 60)
    
    demo = create_demo()
    demo.launch(
        server_name="0.0.0.0",
        server_port=7860,
        share=True
    )

if __name__ == "__main__":
    main()
