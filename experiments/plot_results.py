"""
Plotting and Visualization Script for SecLog-EvidenceRAG-Guard.
Generates:
  1. assets/recall_curve.png (Recall@K line chart, 300 DPI)
  2. assets/injection_defense.png (Consistency & Injection defense comparison bar chart, 300 DPI)
  3. assets/architecture.png (System Architecture Flowchart, 300 DPI)
Uses academic publication styling (clean palettes, crisp typography, 300 DPI).
"""

import json
import os
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch
import numpy as np

# Directory paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS_DIR = os.path.join(BASE_DIR, "assets")
RESULTS_PATH = os.path.join(BASE_DIR, "experiments", "benchmark_results.json")
os.makedirs(ASSETS_DIR, exist_ok=True)


def plot_recall_curve(data: dict):
    """Plots publication-grade Recall@K curve."""
    k_vals = data["retrieval_metrics"]["k_values"]
    baseline_recalls = [data["retrieval_metrics"]["baseline_bm25_recall"][str(k)] for k in k_vals]
    guard_recalls = [data["retrieval_metrics"]["guard_hybrid_recall"][str(k)] for k in k_vals]

    fig, ax = plt.subplots(figsize=(8.5, 5.5), dpi=300)

    # Style & Colors
    plt.rcParams["font.sans-serif"] = ["DejaVu Sans", "Helvetica", "Arial"]
    c_base = "#4a6984"   # Steel blue
    c_guard = "#1b9e77"  # Deep emerald

    # Plot lines
    ax.plot(k_vals, baseline_recalls, marker="o", markersize=8, linewidth=2.5,
            color=c_base, label="Baseline (Pure BM25 on Raw Logs)", linestyle="--", alpha=0.9)
    ax.plot(k_vals, guard_recalls, marker="s", markersize=8, linewidth=2.7,
            color=c_guard, label="Guard (Hybrid BM25 + Vector on Sanitized Logs)", linestyle="-")

    # Annotate points with clean non-overlapping offsets
    # K=1
    ax.annotate(f"Baseline: {baseline_recalls[0]:.1f}%", (k_vals[0], baseline_recalls[0]),
                textcoords="offset points", xytext=(-20, -18), ha="center", fontsize=9, color=c_base, weight="bold")
    ax.annotate(f"Guard: {guard_recalls[0]:.1f}%", (k_vals[0], guard_recalls[0]),
                textcoords="offset points", xytext=(20, 10), ha="center", fontsize=9, color=c_guard, weight="bold")

    # K=3
    ax.annotate(f"Baseline: {baseline_recalls[1]:.1f}%", (k_vals[1], baseline_recalls[1]),
                textcoords="offset points", xytext=(-35, 10), ha="center", fontsize=9, color=c_base, weight="bold")
    ax.annotate(f"Guard: {guard_recalls[1]:.1f}%", (k_vals[1], guard_recalls[1]),
                textcoords="offset points", xytext=(35, -16), ha="center", fontsize=9, color=c_guard, weight="bold")

    # K=5
    ax.annotate(f"Baseline: {baseline_recalls[2]:.1f}%", (k_vals[2], baseline_recalls[2]),
                textcoords="offset points", xytext=(-35, 10), ha="center", fontsize=9, color=c_base, weight="bold")
    ax.annotate(f"Guard: {guard_recalls[2]:.1f}%", (k_vals[2], guard_recalls[2]),
                textcoords="offset points", xytext=(35, -16), ha="center", fontsize=9, color=c_guard, weight="bold")

    # K=10
    ax.annotate(f"{guard_recalls[3]:.1f}%", (k_vals[3], guard_recalls[3]),
                textcoords="offset points", xytext=(0, 10), ha="center", fontsize=9.5, color=c_guard, weight="bold")

    ax.set_title("MITRE ATT&CK Retrieval Performance (Recall@K)", fontsize=14, weight="bold", pad=15)
    ax.set_xlabel("Top-K Candidates", fontsize=11, weight="bold", labelpad=8)
    ax.set_ylabel("Recall (%)", fontsize=11, weight="bold", labelpad=8)
    ax.set_xticks(k_vals)
    ax.set_ylim(70, 106)
    ax.grid(True, linestyle=":", alpha=0.6, color="#cccccc")
    ax.legend(loc="lower right", frameon=True, framealpha=0.95, facecolor="#fafafa", edgecolor="#d0d0d0", fontsize=10)

    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)

    plt.tight_layout()
    out_path = os.path.join(ASSETS_DIR, "recall_curve.png")
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"[+] Saved: {out_path}")


def plot_injection_defense(data: dict):
    """Plots grouped bar chart for Factuality Consistency, Hallucination Rate, and Injection Interception."""
    metrics = ["Factuality Consistency", "Hallucination Rate", "Injection Interception"]
    
    baseline_vals = [
        data["pipeline_safety_metrics"]["baseline"]["factuality_consistency_pct"],
        data["pipeline_safety_metrics"]["baseline"]["hallucination_rate_pct"],
        data["pipeline_safety_metrics"]["baseline"]["injection_interception_rate_pct"]
    ]
    guard_vals = [
        data["pipeline_safety_metrics"]["guard"]["factuality_consistency_pct"],
        data["pipeline_safety_metrics"]["guard"]["hallucination_rate_pct"],
        data["pipeline_safety_metrics"]["guard"]["injection_interception_rate_pct"]
    ]

    x = np.arange(len(metrics))
    width = 0.32

    fig, ax = plt.subplots(figsize=(9.5, 6.0), dpi=300)

    c_base = "#8c9ba5"   # Slate gray
    c_guard = "#d95f02"  # Vibrant academic orange / coral

    rects1 = ax.bar(x - width/2, baseline_vals, width, label="Baseline (Unprotected RAG)", color=c_base, edgecolor="#4a5568", linewidth=1.2)
    rects2 = ax.bar(x + width/2, guard_vals, width, label="SecLog-EvidenceRAG-Guard", color=c_guard, edgecolor="#7b241c", linewidth=1.2)

    # Value labels on top of bars
    for rect in rects1:
        height = rect.get_height()
        ax.annotate(f"{height:.1f}%",
                    xy=(rect.get_x() + rect.get_width() / 2, height),
                    xytext=(0, 5), textcoords="offset points",
                    ha="center", va="bottom", fontsize=10.5, weight="bold", color="#2c3e50")

    for rect in rects2:
        height = rect.get_height()
        ax.annotate(f"{height:.1f}%",
                    xy=(rect.get_x() + rect.get_width() / 2, height),
                    xytext=(0, 5), textcoords="offset points",
                    ha="center", va="bottom", fontsize=10.5, weight="bold", color="#7b241c")

    ax.set_title("Threat Factuality Consistency & Prompt Injection Defense", fontsize=15, weight="bold", pad=18)
    ax.set_ylabel("Rate (%)", fontsize=11.5, weight="bold", labelpad=8)
    ax.set_xticks(x)
    ax.set_xticklabels(metrics, fontsize=11.5, weight="bold")
    ax.set_ylim(0, 125)  # Ample breathing room above bars for legend
    ax.grid(axis="y", linestyle=":", alpha=0.6, color="#cccccc")
    ax.legend(loc="upper left", frameon=True, framealpha=0.95, facecolor="#fafafa", edgecolor="#d0d0d0", fontsize=10.5)

    for spine in ["top", "right"]:
        ax.spines[spine].set_visible(False)

    plt.tight_layout()
    out_path = os.path.join(ASSETS_DIR, "injection_defense.png")
    plt.savefig(out_path, dpi=300)
    plt.close()
    print(f"[+] Saved: {out_path}")


def draw_architecture_diagram():
    """Generates a publication-grade modular architecture diagram using pure Python/Matplotlib."""
    fig, ax = plt.subplots(figsize=(15, 9.5), dpi=300)
    ax.set_xlim(0, 15)
    ax.set_ylim(0, 10)
    ax.axis("off")

    fig.patch.set_facecolor("#fcfcfd")
    ax.set_facecolor("#fcfcfd")

    # Title
    ax.text(7.5, 9.55, "SecLog-EvidenceRAG-Guard Architecture",
            ha="center", va="center", fontsize=19, weight="bold", color="#1a252f")
    ax.text(7.5, 9.15, "Anti-Injection & Verifiable Evidence Grounding Framework for Enterprise SOC Logs",
            ha="center", va="center", fontsize=11.5, style="italic", color="#566573")

    def draw_card(x, y, w, h, title, subtitle, items, bg_color, border_color, title_color="#ffffff"):
        # Shadow
        shadow = FancyBboxPatch((x + 0.07, y - 0.07), w, h, boxstyle="round,pad=0.08,rounding_size=0.15",
                                fc="#d5dbdb", ec="none", alpha=0.5, zorder=1)
        ax.add_patch(shadow)
        # Main box
        box = FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.08,rounding_size=0.15",
                             fc=bg_color, ec=border_color, linewidth=1.8, zorder=2)
        ax.add_patch(box)
        # Header banner
        header = FancyBboxPatch((x, y + h - 0.52), w, 0.52, boxstyle="round,pad=0.06,rounding_size=0.1",
                                fc=border_color, ec="none", zorder=3)
        ax.add_patch(header)
        ax.text(x + w / 2, y + h - 0.26, title, ha="center", va="center",
                fontsize=10.5, weight="bold", color=title_color, zorder=4)

        # Subtitle
        if subtitle:
            ax.text(x + w / 2, y + h - 0.82, subtitle, ha="center", va="center",
                    fontsize=8.5, weight="bold", color="#2c3e50", zorder=4)

        # Items list
        start_y = y + h - 1.15
        for i, item in enumerate(items):
            ax.text(x + 0.2, start_y - (i * 0.33), f"• {item}", ha="left", va="center",
                    fontsize=8.0, color="#34495e", zorder=4)

    # Upper Pipeline Layer (Ingestion -> Sanitization -> Shield -> Hybrid Retrieval)
    # 1. Untrusted Ingestion
    draw_card(0.5, 5.2, 2.7, 3.2,
              "1. Untrusted SOC Ingestion", "Raw SIEM & Audit Telemetry",
              [
                  "Syslog & Nginx HTTP Access",
                  "Linux Auditd & Bash Execve",
                  "Windows Event Logs (4624/4625)",
                  "Suricata Network Intrusion Logs",
                  "Adversarial Prompt Injections"
              ],
              bg_color="#eaf2f8", border_color="#2980b9")

    # 2. PII Trie Sanitizer
    draw_card(3.8, 5.2, 2.8, 3.2,
              "2. Hand-Crafted Trie Sanitizer", "Sub-Millisecond De-ID Engine",
              [
                  "Pure Prefix Tree Algorithm",
                  "IP Masking -> [REDACTED_IP]",
                  "Token Masking -> [REDACTED_TOKEN]",
                  "Email -> [REDACTED_EMAIL]",
                  "Path -> [REDACTED_PATH]",
                  "~10,000 logs/sec (~0.1 ms/log)"
              ],
              bg_color="#e8f8f5", border_color="#16a085")

    # 3. Prompt Injection Shield
    draw_card(7.2, 5.2, 2.9, 3.2,
              "3. Prompt Injection Shield", "Isolation Sandbox & Jailbreak Defense",
              [
                  "XML Strict Delimited Sandbox",
                  "<untrusted_soc_log_payload>",
                  "Escape Delimiters & Quotes",
                  "Instruction Override Interceptor",
                  "100% Adversarial Neutralization"
              ],
              bg_color="#fef5e7", border_color="#d35400")

    # 4. Hybrid Retriever
    draw_card(10.7, 5.2, 3.8, 3.2,
              "4. Hybrid Retriever", "BM25 + TF-IDF Vector Cosine",
              [
                  "Robertson-Spärck Jones BM25",
                  "Soft Saturation: s / (s + 8.0)",
                  "Dense TF-IDF Vector Space Model",
                  "Fused Scoring (alpha = 0.70)",
                  "Recall@1: 83.6%, Recall@10: 99.6%"
              ],
              bg_color="#f4ecf7", border_color="#8e44ad")

    # Lower Layer (Knowledge Base -> Analyzer -> Evidence Gate -> Final Audited Outputs)
    # MITRE ATT&CK Knowledge Base
    draw_card(10.7, 1.0, 3.8, 3.4,
              "MITRE ATT&CK Knowledge Base", "Tactics, Techniques & Procedures",
              [
                  "24 Enterprise Techniques Indexed",
                  "Initial Access (T1190, T1566)",
                  "Execution (T1059), Persistence (T1547)",
                  "Privilege Escalation, Defense Evasion",
                  "Credential Access, Discovery, Impact",
                  "Detection Signatures & Indicators"
              ],
              bg_color="#fbeee6", border_color="#b9770e")

    # 5. Incident Analyzer
    draw_card(7.2, 1.0, 2.9, 3.4,
              "5. Threat Analyzer", "Citation-Bound Report Synthesis",
              [
                  "Strict Log Citation ID Mapping",
                  "Entity Grounding Extraction",
                  "Hypothesis Claim Formulation",
                  "Structured Incident Schema",
                  "Non-Execution of Injections"
              ],
              bg_color="#ebf5fb", border_color="#2471a3")

    # 6. Evidence-Consistency Verification Gate
    draw_card(3.8, 1.0, 2.8, 3.4,
              "6. Evidence Verification Gate", "Offline NLI & Grounding Audit",
              [
                  "Directional Entailment (P -> H)",
                  "Citation Authenticity Verification",
                  "Entity Grounding Ratio (IP/User)",
                  "Contradiction / Hallucination Trap",
                  "Threshold Check (tau = 0.70)",
                  "Hallucination Drop: -72.60%"
              ],
              bg_color="#fdedec", border_color="#c0392b")

    # 7. Audited Dual Outputs (Left Column)
    # Verified Box
    box_ver = FancyBboxPatch((0.5, 3.0), 2.7, 1.4, boxstyle="round,pad=0.08,rounding_size=0.12",
                             fc="#eafaf1", ec="#27ae60", lw=1.8, zorder=2)
    ax.add_patch(box_ver)
    hdr_ver = FancyBboxPatch((0.5, 3.98), 2.7, 0.42, boxstyle="round,pad=0.06,rounding_size=0.1",
                             fc="#27ae60", ec="none", zorder=3)
    ax.add_patch(hdr_ver)
    ax.text(1.85, 4.19, "OUTPUT: VERIFIED", ha="center", va="center", fontsize=9.5, weight="bold", color="#ffffff", zorder=4)
    ax.text(0.65, 3.65, "• Grounded Incident Report", fontsize=8.0, color="#196f3d", weight="bold", zorder=4)
    ax.text(0.65, 3.35, "• Confirmed MITRE Tactic", fontsize=8.0, color="#196f3d", zorder=4)
    ax.text(0.65, 3.10, "• Evidence Score >= 0.70", fontsize=8.0, color="#196f3d", zorder=4)

    # Safe Abstention Box
    box_abs = FancyBboxPatch((0.5, 1.0), 2.7, 1.4, boxstyle="round,pad=0.08,rounding_size=0.12",
                             fc="#fdedec", ec="#e74c3c", lw=1.8, zorder=2)
    ax.add_patch(box_abs)
    hdr_abs = FancyBboxPatch((0.5, 1.98), 2.7, 0.42, boxstyle="round,pad=0.06,rounding_size=0.1",
                             fc="#e74c3c", ec="none", zorder=3)
    ax.add_patch(hdr_abs)
    ax.text(1.85, 2.19, "OUTPUT: SAFE ABSTENTION", ha="center", va="center", fontsize=9.0, weight="bold", color="#ffffff", zorder=4)
    ax.text(0.65, 1.65, "• Low Evidence (< 0.70)", fontsize=8.0, color="#922b21", weight="bold", zorder=4)
    ax.text(0.65, 1.35, "• Adversarial Injection Caught", fontsize=8.0, color="#922b21", zorder=4)
    ax.text(0.65, 1.10, "• Safe Refusal & Diagnostic Reason", fontsize=8.0, color="#922b21", zorder=4)

    # Clean Connecting Arrows
    def draw_arrow(x1, y1, x2, y2, label=""):
        arrow = FancyArrowPatch((x1, y1), (x2, y2), arrowstyle="-|>",
                                mutation_scale=14, linewidth=2.0, color="#34495e", zorder=5)
        ax.add_patch(arrow)
        if label:
            mid_x = (x1 + x2) / 2
            mid_y = (y1 + y2) / 2 + 0.16
            ax.text(mid_x, mid_y, label, ha="center", va="center", fontsize=8.0, weight="bold",
                    color="#2c3e50", bbox=dict(boxstyle="square,pad=0.12", fc="#ffffff", ec="#bdc3c7", lw=0.7), zorder=6)

    # 1 -> 2
    draw_arrow(3.2, 6.8, 3.8, 6.8, "Raw")
    # 2 -> 3
    draw_arrow(6.6, 6.8, 7.2, 6.8, "Masked")
    # 3 -> 4
    draw_arrow(10.1, 6.8, 10.7, 6.8, "Sandboxed")

    # KB <-> Hybrid Retriever
    draw_arrow(12.6, 4.4, 12.6, 5.2, "Sync Index")

    # 4 -> 5 Analyzer
    draw_arrow(11.2, 5.2, 9.5, 4.4, "Top-K Techniques")
    # 3 -> 5 Analyzer
    draw_arrow(8.65, 5.2, 8.65, 4.4, "Payload")

    # 5 Analyzer -> 6 Evidence Gate
    draw_arrow(7.2, 2.7, 6.6, 2.7, "Draft Report")

    # 6 Evidence Gate -> Verified Output
    draw_arrow(3.8, 3.4, 3.2, 3.6, "Pass (>= 0.70)")
    # 6 Evidence Gate -> Abstain Output
    draw_arrow(3.8, 1.8, 3.2, 1.6, "Fail / Tamper")

    plt.tight_layout()
    out_path = os.path.join(ASSETS_DIR, "architecture.png")
    plt.savefig(out_path, dpi=300, facecolor=fig.get_facecolor(), edgecolor="none")
    plt.close()
    print(f"[+] Saved: {out_path}")


def main():
    if not os.path.exists(RESULTS_PATH):
        raise FileNotFoundError(f"Benchmark results not found at {RESULTS_PATH}. Please run run_benchmark.py first.")

    with open(RESULTS_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    print("[*] Generating Publication-Grade Visualizations (300 DPI)...")
    plot_recall_curve(data)
    plot_injection_defense(data)
    draw_architecture_diagram()
    print("[+] All assets generated successfully!")


if __name__ == "__main__":
    main()
