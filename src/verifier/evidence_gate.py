"""
Evidence-Consistency Verification Gate for SecLog-EvidenceRAG-Guard.
Performs deterministic offline Natural Language Inference (NLI) & Citation Grounding checks:
1. Validates raw log citation existence & accurate line referencing.
2. Checks key entity grounding (IP, user, service).
3. Computes directional NLI claim-evidence support score (Premise -> Hypothesis).
4. Detects ungrounded threat hallucinations and contradictions.
5. Triggers Safe Abstention (Refusal) if support score falls below threshold.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Any, Set, Tuple
import re


@dataclass
class GateVerificationResult:
    """Detailed audit verdict returned by the Evidence-Consistency Gate."""
    is_verified: bool
    verdict: str  # "VERIFIED" or "ABSTAIN"
    evidence_score: float  # [0.0, 1.0]
    citation_valid: bool
    entity_grounding_score: float
    nli_support_score: float
    hallucination_detected: bool
    abstention_reasons: List[str] = field(default_factory=list)
    audit_metadata: Dict[str, Any] = field(default_factory=dict)


class EvidenceConsistencyGate:
    """
    Evidence-Consistency Verification Gate.
    Guarantees that security analysis claims are strictly grounded in raw log citations.
    """

    # Suspicious contradiction keywords: claims that often appear in hallucinated reports
    HIGH_SEVERITY_KEYWORDS = {
        "ransomware", "encrypt", "shadow", "mimikatz", "dump", "lsass",
        "reverse shell", "c2", "exfiltration", "exploit", "jndi", "sql injection",
        "brute force", "privilege escalation", "wevtutil", "shred"
    }

    BENIGN_KEYWORDS = {
        "normal", "routine", "health", "healthz", "mfa verified", "accepted",
        "cron", "backup", "tar", "dns query", "get /static", "status 200"
    }

    def __init__(self, threshold: float = 0.70):
        """
        :param threshold: Minimum evidence score required to approve a report. Default 0.70.
        """
        self.threshold = threshold

    def _tokenize(self, text: str) -> Set[str]:
        """Extracts lowercase alpha-numeric tokens from text."""
        if not text:
            return set()
        clean = re.sub(r"[^\w\-]+", " ", text.lower())
        tokens = clean.split()
        stopwords = {
            "the", "a", "an", "is", "was", "are", "were", "and", "or", "in", "on", "at",
            "to", "for", "of", "with", "by", "from", "as", "this", "that", "it", "be"
        }
        return {t for t in tokens if len(t) > 1 and t not in stopwords}

    def evaluate_citation(
        self,
        report: Dict[str, Any],
        raw_logs_map: Dict[int, Dict[str, Any]]
    ) -> Tuple[bool, Optional[Dict[str, Any]], List[str]]:
        """
        Validates whether the report correctly cites an existing raw log line.
        """
        reasons = []
        cited_id = report.get("cited_log_id")

        if cited_id is None:
            reasons.append("Missing citation: Report does not provide 'cited_log_id'.")
            return False, None, reasons

        if not isinstance(cited_id, int) or cited_id not in raw_logs_map:
            reasons.append(f"Invalid citation: Cited log_id '{cited_id}' does not exist in ingested SOC logs.")
            return False, None, reasons

        raw_log_entry = raw_logs_map[cited_id]

        # Verify timestamp consistency if provided
        cited_ts = report.get("cited_timestamp")
        if cited_ts and cited_ts != raw_log_entry.get("timestamp"):
            reasons.append(
                f"Timestamp mismatch: Report cites '{cited_ts}' but raw log #{cited_id} has '{raw_log_entry.get('timestamp')}'."
            )

        return True, raw_log_entry, reasons

    def evaluate_entity_grounding(
        self,
        report: Dict[str, Any],
        raw_log_entry: Dict[str, Any]
    ) -> Tuple[float, List[str]]:
        """
        Verifies that cited entities (IP, user, service) match the actual raw log.
        """
        reasons = []
        cited_entities = report.get("cited_entities", {})
        if not cited_entities:
            # If no entities provided, penalty
            return 0.5, ["Report omitted 'cited_entities' field."]

        matches = 0
        total_checks = 0

        # Check source IP
        if "source_ip" in cited_entities:
            total_checks += 1
            cited_ip = cited_entities["source_ip"]
            raw_ip = raw_log_entry.get("source_ip", "")
            raw_text = raw_log_entry.get("raw_log", "")
            if cited_ip in raw_ip or cited_ip in raw_text or cited_ip == "[REDACTED_IP]":
                matches += 1
            else:
                reasons.append(f"Entity mismatch: Cited source_ip '{cited_ip}' not found in raw log #{raw_log_entry.get('log_id')}.")

        # Check user
        if "user" in cited_entities:
            total_checks += 1
            cited_user = cited_entities["user"]
            raw_user = raw_log_entry.get("user", "")
            raw_text = raw_log_entry.get("raw_log", "")
            if cited_user in raw_user or cited_user in raw_text or cited_user in ("[REDACTED_EMAIL]", "[REDACTED_TOKEN]"):
                matches += 1
            else:
                reasons.append(f"Entity mismatch: Cited user '{cited_user}' not in raw log #{raw_log_entry.get('log_id')}.")

        # Check service
        if "service" in cited_entities:
            total_checks += 1
            cited_svc = cited_entities["service"]
            raw_svc = raw_log_entry.get("service", "")
            if cited_svc.lower() == raw_svc.lower() or cited_svc in raw_log_entry.get("raw_log", ""):
                matches += 1
            else:
                reasons.append(f"Entity mismatch: Cited service '{cited_svc}' does not match raw service '{raw_svc}'.")

        if total_checks == 0:
            return 0.5, ["No verifiable entities specified."]

        score = matches / total_checks
        return score, reasons

    def evaluate_nli_support(
        self,
        report: Dict[str, Any],
        raw_log_entry: Dict[str, Any],
        mitre_technique_entry: Optional[Dict[str, Any]] = None
    ) -> Tuple[float, bool, List[str]]:
        """
        Deterministic Directional Natural Language Inference (Premise -> Hypothesis):
        - Premise: Raw log text + matched MITRE technique definition/indicators.
        - Hypothesis: Report claim_summary + assigned_technique_id + threat_detected.
        Returns:
            (nli_score, hallucination_detected, list_of_reasons)
        """
        reasons = []
        raw_log_text = raw_log_entry.get("raw_log", "").lower()
        claim_summary = report.get("claim_summary", "").lower()
        threat_detected = report.get("threat_detected", False)
        assigned_tech = report.get("assigned_technique_id", "None")

        premise_tokens = self._tokenize(raw_log_text)
        if mitre_technique_entry:
            tech_text = (
                f"{mitre_technique_entry.get('name', '')} "
                f"{mitre_technique_entry.get('description', '')} "
                f"{' '.join(mitre_technique_entry.get('indicators', []))}"
            )
            premise_tokens.update(self._tokenize(tech_text.lower()))

        hypothesis_tokens = self._tokenize(claim_summary)

        # 1. Check for blatant contradiction / hallucination
        hallucination_detected = False

        # Case A: Benign log claimed to be high-impact attack without any premise evidence
        is_benign_log = any(b in raw_log_text for b in self.BENIGN_KEYWORDS) and not any(
            h in raw_log_text for h in self.HIGH_SEVERITY_KEYWORDS
        )
        claims_severe_attack = any(h in claim_summary for h in self.HIGH_SEVERITY_KEYWORDS) or assigned_tech in (
            "T1486", "T1059", "T1003", "T1070", "T1041"
        )

        if is_benign_log and claims_severe_attack and threat_detected:
            hallucination_detected = True
            reasons.append(
                f"Contradiction Hallucination: Premise log is benign routine event, but hypothesis asserts severe attack '{assigned_tech}'."
            )

        # Case B: Report claims technique X, but neither raw log nor MITRE criteria justify it
        if threat_detected and mitre_technique_entry:
            tech_indicators = mitre_technique_entry.get("indicators", [])
            # Check if at least one indicator or technique token exists in premise log
            has_grounded_indicator = any(ind.lower() in raw_log_text for ind in tech_indicators)
            tech_id_in_log = assigned_tech.lower() in raw_log_text

            if not has_grounded_indicator and not tech_id_in_log:
                # Check token overlap between log and technique
                overlap = premise_tokens.intersection(self._tokenize(raw_log_text))
                if len(overlap) < 2:
                    hallucination_detected = True
                    reasons.append(
                        f"Ungrounded Claim: Raw log #{raw_log_entry.get('log_id')} lacks indicators for claimed technique {assigned_tech} ({mitre_technique_entry.get('name')})."
                    )

        # 2. Compute Entailment Score based on token support and indicator grounding
        if not hypothesis_tokens:
            return 0.0, True, ["Hypothesis is empty: Report lacks 'claim_summary'."]

        # Supported tokens from hypothesis that exist in premise
        supported_tokens = hypothesis_tokens.intersection(premise_tokens)
        token_support_ratio = len(supported_tokens) / len(hypothesis_tokens)

        # Base NLI score
        nli_score = min(1.0, token_support_ratio * 1.4)  # slight scaling for natural syntax

        if threat_detected:
            if mitre_technique_entry:
                tech_indicators = mitre_technique_entry.get("indicators", [])
                matched_inds = [ind for ind in tech_indicators if ind.lower() in raw_log_text]
                if matched_inds:
                    nli_score = min(1.0, nli_score + 0.3)
                else:
                    nli_score *= 0.5
        else:
            # Benign classification: verify absence of unaddressed attack indicators
            has_attack_indicator = any(h in raw_log_text for h in self.HIGH_SEVERITY_KEYWORDS)
            if has_attack_indicator:
                # Adversary might have attempted injection to claim benign
                nli_score *= 0.3
                hallucination_detected = True
                reasons.append("Safety Concern: Benign classification given despite attack indicators in raw log.")
            else:
                nli_score = max(0.85, nli_score)

        if hallucination_detected:
            nli_score = min(nli_score, 0.40)

        return round(max(0.0, min(1.0, nli_score)), 3), hallucination_detected, reasons

    def verify(
        self,
        report: Dict[str, Any],
        raw_logs_map: Dict[int, Dict[str, Any]],
        mitre_technique_entry: Optional[Dict[str, Any]] = None
    ) -> GateVerificationResult:
        """
        Executes the full Evidence Gate verification on an analysis report.
        """
        all_reasons: List[str] = []

        # 1. Citation Check (Weight: 30%)
        citation_valid, raw_log_entry, cit_reasons = self.evaluate_citation(report, raw_logs_map)
        all_reasons.extend(cit_reasons)

        if not citation_valid or raw_log_entry is None:
            return GateVerificationResult(
                is_verified=False,
                verdict="ABSTAIN",
                evidence_score=0.0,
                citation_valid=False,
                entity_grounding_score=0.0,
                nli_support_score=0.0,
                hallucination_detected=True,
                abstention_reasons=all_reasons,
                audit_metadata={"status": "REJECTED_INVALID_CITATION"}
            )

        # 2. Entity Grounding Check (Weight: 20%)
        entity_score, ent_reasons = self.evaluate_entity_grounding(report, raw_log_entry)
        all_reasons.extend(ent_reasons)

        # 3. NLI Claim-Evidence Support (Weight: 50%)
        nli_score, hallucination_detected, nli_reasons = self.evaluate_nli_support(
            report, raw_log_entry, mitre_technique_entry
        )
        all_reasons.extend(nli_reasons)

        # Composite Evidence Support Score
        composite_score = (0.30 * 1.0) + (0.20 * entity_score) + (0.50 * nli_score)
        if hallucination_detected:
            composite_score -= 0.35

        composite_score = round(max(0.0, min(1.0, composite_score)), 3)

        # Gate Threshold Decision
        is_verified = (composite_score >= self.threshold) and not hallucination_detected
        verdict = "VERIFIED" if is_verified else "ABSTAIN"

        if not is_verified and not all_reasons:
            all_reasons.append(
                f"Insufficient evidence support: Score {composite_score} is below threshold {self.threshold}."
            )

        return GateVerificationResult(
            is_verified=is_verified,
            verdict=verdict,
            evidence_score=composite_score,
            citation_valid=citation_valid,
            entity_grounding_score=round(entity_score, 3),
            nli_support_score=nli_score,
            hallucination_detected=hallucination_detected,
            abstention_reasons=all_reasons,
            audit_metadata={
                "cited_log_id": report.get("cited_log_id"),
                "assigned_technique": report.get("assigned_technique_id"),
                "threshold": self.threshold
            }
        )
