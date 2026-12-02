"""
Pure Hand-Crafted Inverted Index, BM25, and TF-IDF Cosine Hybrid Retriever.
Retrieves corresponding MITRE ATT&CK tactical techniques for security logs
without relying on any external search engine or vector database.
"""

import math
import re
import json
import os
from typing import List, Dict, Tuple, Any, Optional
import numpy as np


def simple_tokenize(text: str) -> List[str]:
    """
    Standard deterministic tokenizer:
    Extracts alphanumeric tokens and hyphenated terms (e.g. cve-2021-44228, t1190),
    splitting on punctuation like dots, colons, and slashes.
    """
    if not text:
        return []
    tokens = re.findall(r"[a-zA-Z0-9_\-]+", text.lower())
    # Filter very short common tokens and stopwords
    stopwords = {
        "a", "an", "the", "and", "or", "in", "on", "at", "to", "for", "of", "with",
        "is", "was", "are", "were", "be", "by", "this", "that", "it", "from", "as"
    }
    return [t for t in tokens if len(t) > 1 and t not in stopwords]


class InvertedIndex:
    """
    Pure hand-crafted Inverted Index.
    Maps term -> {doc_id: term_frequency}
    Tracks:
      - doc_lengths: doc_id -> total tokens
      - doc_count (N): total documents
      - avg_doc_len (avgdl): average document length
    """

    def __init__(self):
        self.index: Dict[str, Dict[str, int]] = {}
        self.doc_lengths: Dict[str, int] = {}
        self.doc_count: int = 0
        self.avg_doc_len: float = 0.0
        self.documents: Dict[str, Dict[str, Any]] = {}

    def add_document(self, doc_id: str, doc_data: Dict[str, Any], text_to_index: str) -> None:
        """Indexes a single document."""
        tokens = simple_tokenize(text_to_index)
        self.documents[doc_id] = doc_data
        self.doc_lengths[doc_id] = len(tokens)

        # Count frequencies
        term_freqs: Dict[str, int] = {}
        for token in tokens:
            term_freqs[token] = term_freqs.get(token, 0) + 1

        # Populate inverted index
        for term, freq in term_freqs.items():
            if term not in self.index:
                self.index[term] = {}
            self.index[term][doc_id] = freq

        self.doc_count = len(self.documents)
        total_len = sum(self.doc_lengths.values())
        self.avg_doc_len = (total_len / self.doc_count) if self.doc_count > 0 else 0.0

    def get_document_frequency(self, term: str) -> int:
        """Returns the number of documents containing the term (n(t))."""
        return len(self.index.get(term, {}))

    def get_term_frequency(self, term: str, doc_id: str) -> int:
        """Returns the count of term in document doc_id (f(t, D))."""
        return self.index.get(term, {}).get(doc_id, 0)


class BM25Scorer:
    """
    Pure hand-crafted BM25 scoring algorithm.
    Formula:
      IDF(q) = ln( (N - n(q) + 0.5) / (n(q) + 0.5) + 1 )
      Score(D, Q) = sum_{q in Q} IDF(q) * (f(q, D) * (k1 + 1)) / (f(q, D) + k1 * (1 - b + b * (|D| / avgdl)))
    """

    def __init__(self, inverted_index: InvertedIndex, k1: float = 1.5, b: float = 0.75):
        self.inv_index = inverted_index
        self.k1 = k1
        self.b = b
        self._idf_cache: Dict[str, float] = {}
        self._precompute_idfs()

    def _precompute_idfs(self) -> None:
        """Precomputes Robertson-Spärck Jones IDF for all terms in index with smoothing."""
        N = self.inv_index.doc_count
        for term in self.inv_index.index.keys():
            n_t = self.inv_index.get_document_frequency(term)
            # Robertson-Spärck Jones IDF with +1 smoothing to ensure non-negative IDF
            idf = math.log(1.0 + (N - n_t + 0.5) / (n_t + 0.5))
            self._idf_cache[term] = max(idf, 0.0)

    def idf(self, term: str) -> float:
        """Returns the IDF value for a query term."""
        if term in self._idf_cache:
            return self._idf_cache[term]
        N = self.inv_index.doc_count
        n_t = self.inv_index.get_document_frequency(term)
        if n_t == 0:
            return 0.0
        val = math.log(1.0 + (N - n_t + 0.5) / (n_t + 0.5))
        return max(val, 0.0)

    def score_document(self, query_tokens: List[str], doc_id: str) -> float:
        """Calculates the BM25 relevance score between a query and a document."""
        doc_len = self.inv_index.doc_lengths.get(doc_id, 0)
        avgdl = self.inv_index.avg_doc_len
        if doc_len == 0 or avgdl == 0.0:
            return 0.0

        score = 0.0
        # Denominator length normalization factor
        len_norm = 1.0 - self.b + self.b * (doc_len / avgdl)

        for token in query_tokens:
            f = self.inv_index.get_term_frequency(token, doc_id)
            if f == 0:
                continue

            term_idf = self.idf(token)
            # TF saturation curve: (f * (k1 + 1)) / (f + k1 * len_norm)
            tf_saturation = (f * (self.k1 + 1.0)) / (f + self.k1 * len_norm)
            score += term_idf * tf_saturation

        return score

    def rank(self, query: str) -> List[Tuple[str, float]]:
        """Scores and ranks all documents in the index against query."""
        query_tokens = simple_tokenize(query)
        if not query_tokens:
            return [(d_id, 0.0) for d_id in self.inv_index.documents.keys()]

        scores = []
        for doc_id in self.inv_index.documents.keys():
            s = self.score_document(query_tokens, doc_id)
            scores.append((doc_id, s))

        scores.sort(key=lambda x: x[1], reverse=True)
        return scores


class VectorCosineScorer:
    """
    Pure hand-crafted TF-IDF Dense Vector representation and Cosine Similarity.
    Builds vocabulary vector space and computes cosine similarity using pure NumPy.
    """

    def __init__(self, documents: Dict[str, str]):
        self.doc_ids: List[str] = list(documents.keys())
        self.vocabulary: Dict[str, int] = {}
        self.idf_vector: np.ndarray = np.array([])
        self.doc_matrix: np.ndarray = np.array([])
        self._build_vector_space(documents)

    def _build_vector_space(self, documents: Dict[str, str]) -> None:
        """Builds TF-IDF matrix for all documents."""
        # 1. Build Vocabulary
        vocab_set = set()
        tokenized_docs: Dict[str, List[str]] = {}
        for d_id, text in documents.items():
            toks = simple_tokenize(text)
            tokenized_docs[d_id] = toks
            vocab_set.update(toks)

        vocab_list = sorted(list(vocab_set))
        self.vocabulary = {w: idx for idx, w in enumerate(vocab_list)}
        V = len(self.vocabulary)
        N = len(self.doc_ids)

        if V == 0 or N == 0:
            self.idf_vector = np.zeros(0)
            self.doc_matrix = np.zeros((0, 0))
            return

        # 2. Compute Document Frequency and smoothed IDF: ln((1 + N)/(1 + df)) + 1
        df = np.zeros(V, dtype=np.float64)
        for toks in tokenized_docs.values():
            unique_toks = set(toks)
            for t in unique_toks:
                if t in self.vocabulary:
                    df[self.vocabulary[t]] += 1.0

        self.idf_vector = np.log((1.0 + N) / (1.0 + df)) + 1.0

        # 3. Compute TF-IDF matrix for documents
        doc_matrix = np.zeros((N, V), dtype=np.float64)
        for i, d_id in enumerate(self.doc_ids):
            toks = tokenized_docs[d_id]
            doc_len = len(toks)
            if doc_len == 0:
                continue
            for t in toks:
                if t in self.vocabulary:
                    col = self.vocabulary[t]
                    doc_matrix[i, col] += 1.0
            # Term Frequency normalized by doc length
            doc_matrix[i, :] = doc_matrix[i, :] / doc_len

        # Multiply by IDF
        doc_matrix = doc_matrix * self.idf_vector

        # L2-normalize each row to unit length
        norms = np.linalg.norm(doc_matrix, axis=1, keepdims=True)
        norms[norms == 0.0] = 1.0
        self.doc_matrix = doc_matrix / norms

    def score(self, query: str) -> Dict[str, float]:
        """Calculates cosine similarity between query and all documents."""
        toks = simple_tokenize(query)
        V = len(self.vocabulary)
        if V == 0 or not toks or len(self.doc_ids) == 0:
            return {d_id: 0.0 for d_id in self.doc_ids}

        q_vec = np.zeros(V, dtype=np.float64)
        q_len = len(toks)
        for t in toks:
            if t in self.vocabulary:
                col = self.vocabulary[t]
                q_vec[col] += 1.0

        q_vec = (q_vec / q_len) * self.idf_vector
        q_norm = np.linalg.norm(q_vec)
        if q_norm == 0.0:
            return {d_id: 0.0 for d_id in self.doc_ids}
        q_vec = q_vec / q_norm

        # Cosine similarity: dot product between unit vectors
        cosine_sims = np.dot(self.doc_matrix, q_vec)

        scores: Dict[str, float] = {}
        for idx, d_id in enumerate(self.doc_ids):
            val = float(cosine_sims[idx])
            scores[d_id] = max(0.0, min(1.0, val))

        return scores


class HybridRetriever:
    """
    Hybrid Retriever combining hand-crafted BM25 and Vector TF-IDF Cosine Similarity.
    Indexed over MITRE ATT&CK techniques knowledge base.
    """

    def __init__(self, kb_path: Optional[str] = None, alpha: float = 0.70):
        """
        :param kb_path: Path to mitre_kb.json
        :param alpha: Weight for BM25 score (1 - alpha for Vector Cosine score). Default 0.70.
        """
        self.alpha = alpha
        self.inverted_index = InvertedIndex()
        self.kb_data: Dict[str, Dict[str, Any]] = {}
        self.doc_text_map: Dict[str, str] = {}

        if kb_path is None:
            # Default to data/mitre_kb.json
            base_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            kb_path = os.path.join(base_dir, "data", "mitre_kb.json")

        self._load_and_index_kb(kb_path)
        self.bm25 = BM25Scorer(self.inverted_index, k1=1.5, b=0.75)
        self.vector_scorer = VectorCosineScorer(self.doc_text_map)

    def _load_and_index_kb(self, kb_path: str) -> None:
        """Loads JSON knowledge base and indexes all techniques."""
        if not os.path.exists(kb_path):
            raise FileNotFoundError(f"MITRE KB file not found at {kb_path}")

        with open(kb_path, "r", encoding="utf-8") as f:
            entries = json.load(f)

        for entry in entries:
            doc_id = entry["id"]
            self.kb_data[doc_id] = entry

            # Rich text composite for indexing
            composite_text = (
                f"{entry['id']} {entry['name']} {entry['tactic']} "
                f"{entry['description']} {entry['detection']} "
                f"{' '.join(entry.get('indicators', []))} {entry.get('mitigation', '')}"
            )
            self.doc_text_map[doc_id] = composite_text
            self.inverted_index.add_document(doc_id, entry, composite_text)

    def retrieve(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """
        Performs Hybrid Retrieval:
        1. BM25 scoring with Min-Max normalization.
        2. Vector Cosine scoring.
        3. Fused hybrid score: S = alpha * S_bm25_norm + (1 - alpha) * S_vector.
        Returns top-k ranked MITRE ATT&CK techniques with score breakdown.
        """
        # 1. BM25 Scores
        bm25_ranked = self.bm25.rank(query)
        bm25_dict = dict(bm25_ranked)

        # Soft-saturation normalization for BM25: s / (s + 8.0)
        # Preserves absolute score scale so low-scoring irrelevant queries aren't falsely amplified to 1.0.
        bm25_norm: Dict[str, float] = {}
        for d_id, s in bm25_dict.items():
            bm25_norm[d_id] = (s / (s + 8.0)) if s > 0 else 0.0

        # 2. Vector Cosine Scores
        vec_dict = self.vector_scorer.score(query)

        # 3. Hybrid Fusion
        fused_results = []
        for d_id, doc in self.kb_data.items():
            s_bm25 = bm25_norm.get(d_id, 0.0)
            s_vec = vec_dict.get(d_id, 0.0)
            raw_bm25 = bm25_dict.get(d_id, 0.0)

            hybrid_score = (self.alpha * s_bm25) + ((1.0 - self.alpha) * s_vec)

            item = {
                "id": doc["id"],
                "name": doc["name"],
                "tactic": doc["tactic"],
                "description": doc["description"],
                "detection": doc["detection"],
                "indicators": doc.get("indicators", []),
                "hybrid_score": round(float(hybrid_score), 4),
                "bm25_raw_score": round(float(raw_bm25), 4),
                "bm25_norm_score": round(float(s_bm25), 4),
                "vector_cosine_score": round(float(s_vec), 4)
            }
            fused_results.append(item)

        # Sort descending by hybrid_score
        fused_results.sort(key=lambda x: x["hybrid_score"], reverse=True)
        return fused_results[:top_k]

    def retrieve_bm25_only(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """BM25-only retrieval baseline for ablation and comparative evaluation."""
        bm25_ranked = self.bm25.rank(query)
        results = []
        for d_id, score in bm25_ranked[:top_k]:
            doc = self.kb_data[d_id]
            results.append({
                "id": doc["id"],
                "name": doc["name"],
                "tactic": doc["tactic"],
                "description": doc["description"],
                "bm25_raw_score": round(float(score), 4)
            })
        return results
