"""
High-Performance PII and Sensitive Data Sanitizer using a Hand-Crafted Prefix Tree (Trie).
Implements sub-millisecond de-identification for:
- IP Addresses -> [REDACTED_IP]
- User / Bearer / API Tokens -> [REDACTED_TOKEN]
- Email Addresses -> [REDACTED_EMAIL]
- Sensitive System Paths and Keys -> [REDACTED_PATH] / [REDACTED_SECRET]
"""

import re
import time
from typing import Dict, List, Optional, Tuple, Any


class TrieNode:
    """A single node in the Prefix Tree (Trie)."""
    __slots__ = ("children", "is_end", "replacement", "category", "consume_token")

    def __init__(self):
        self.children: Dict[str, "TrieNode"] = {}
        self.is_end: bool = False
        self.replacement: Optional[str] = None
        self.category: Optional[str] = None
        self.consume_token: bool = False


class TrieSanitizer:
    """
    Pure hand-crafted Trie algorithm for high-performance multi-pattern string matching
    and PII de-identification in security logs.
    """

    # Pre-compiled high-speed deterministic regexes for variable-length entities
    # like IP addresses and email formats.
    IPV4_PATTERN = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b")
    EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

    def __init__(self):
        self.root = TrieNode()
        self._total_patterns: int = 0
        self._load_default_sensitive_vocabulary()

    def insert(
        self,
        pattern: str,
        replacement: str,
        category: str = "KEYWORD",
        consume_token: bool = False
    ) -> None:
        """
        Inserts a pattern string into the Trie.
        :param pattern: The target substring to detect.
        :param replacement: The redaction token (e.g. [REDACTED_PATH]).
        :param category: Category of entity (PATH, TOKEN_PREFIX, SECRET, etc.).
        :param consume_token: If True, once prefix matches, consumes all subsequent non-whitespace
                              characters until next delimiter (e.g. for API keys or JWT tokens).
        """
        if not pattern:
            return

        current = self.root
        for char in pattern:
            if char not in current.children:
                current.children[char] = TrieNode()
            current = current.children[char]

        current.is_end = True
        current.replacement = replacement
        current.category = category
        current.consume_token = consume_token
        self._total_patterns += 1

    def search(self, pattern: str) -> bool:
        """Searches if an exact pattern exists in the Trie."""
        current = self.root
        for char in pattern:
            if char not in current.children:
                return False
            current = current.children[char]
        return current.is_end

    def starts_with(self, prefix: str) -> bool:
        """Checks if any pattern in the Trie starts with prefix."""
        current = self.root
        for char in prefix:
            if char not in current.children:
                return False
            current = current.children[char]
        return True

    def find_longest_match(self, text: str, start_idx: int) -> Tuple[int, Optional[str], Optional[str], bool]:
        """
        Finds the longest matching pattern in the Trie starting at text[start_idx].
        Returns:
            (match_length, replacement, category, consume_token)
        """
        current = self.root
        last_match_len = 0
        last_replacement = None
        last_category = None
        last_consume = False

        text_len = len(text)
        idx = start_idx

        while idx < text_len:
            char = text[idx]
            if char not in current.children:
                break
            current = current.children[char]
            idx += 1

            if current.is_end:
                last_match_len = idx - start_idx
                last_replacement = current.replacement
                last_category = current.category
                last_consume = current.consume_token

        return last_match_len, last_replacement, last_category, last_consume

    def _load_default_sensitive_vocabulary(self) -> None:
        """Loads enterprise-grade sensitive paths, token prefixes, and secret keywords."""
        # 1. Sensitive file system paths
        sensitive_paths = [
            "/etc/shadow",
            "/etc/passwd",
            "/etc/sudoers",
            "/var/log/auth.log",
            "/var/log/syslog",
            "/var/log/secure_audit.log",
            "/var/run/secrets",
            "~/.bash_history",
            "~/.ssh/id_rsa",
            "C:\\Windows\\System32\\config\\SAM",
            "C:\\Windows\\Temp\\sam.save",
            "C:\\Windows\\Temp\\system.save",
            "/backup/daily.tar.gz",
        ]
        for path in sensitive_paths:
            self.insert(path, "[REDACTED_PATH]", category="PATH", consume_token=False)

        # 2. Token and Key prefixes (where the value continues until delimiter)
        token_prefixes = [
            ("tok_live_", "[REDACTED_TOKEN]", "TOKEN"),
            ("tok_test_", "[REDACTED_TOKEN]", "TOKEN"),
            ("sk_live_", "[REDACTED_TOKEN]", "TOKEN"),
            ("eyJhbGciOi", "[REDACTED_TOKEN]", "JWT"),
            ("eyJtoken", "[REDACTED_TOKEN]", "JWT"),
            ("auth_token=", "auth_token=[REDACTED_TOKEN]", "TOKEN"),
            ("intercepted_bearer=", "intercepted_bearer=[REDACTED_TOKEN]", "TOKEN"),
            ("leaked_token=", "leaked_token=[REDACTED_TOKEN]", "TOKEN"),
            ("api_key=", "api_key=[REDACTED_KEY]", "KEY"),
            ("secret_key_", "[REDACTED_KEY]", "KEY"),
        ]
        for prefix, repl, cat in token_prefixes:
            self.insert(prefix, repl, category=cat, consume_token=True)

        # 3. Confidential keywords
        confidential_keywords = [
            ("AWS_SECRET_ACCESS_KEY", "[REDACTED_SECRET]", "SECRET"),
            ("PRIVATE KEY-----", "[REDACTED_KEY]-----", "KEY"),
            ("password=", "password=[REDACTED_PWD]", "CREDENTIAL"),
        ]
        for kw, repl, cat in confidential_keywords:
            self.insert(kw, repl, category=cat, consume_token=False)

    def sanitize(self, text: str) -> str:
        """
        Scans and sanitizes the input text:
        1. Pure Trie sliding-window replacement for sensitive paths, keywords, and token prefixes.
        2. Fast IP address masking to [REDACTED_IP].
        3. Email address masking to [REDACTED_EMAIL].
        """
        if not text:
            return ""

        # Step 1: Scan using Trie
        result_chars: List[str] = []
        i = 0
        n = len(text)
        delimiters = set(" \t\r\n\"';,)(<>}{")

        while i < n:
            match_len, replacement, category, consume = self.find_longest_match(text, i)
            if match_len > 0 and replacement is not None:
                if consume:
                    # Continue consuming non-delimiter characters
                    end_idx = i + match_len
                    while end_idx < n and text[end_idx] not in delimiters:
                        end_idx += 1
                    result_chars.append(replacement)
                    i = end_idx
                else:
                    result_chars.append(replacement)
                    i += match_len
            else:
                result_chars.append(text[i])
                i += 1

        trie_sanitized = "".join(result_chars)

        # Step 2: Mask IP Addresses
        ip_sanitized = self.IPV4_PATTERN.sub("[REDACTED_IP]", trie_sanitized)

        # Step 3: Mask Emails
        final_sanitized = self.EMAIL_PATTERN.sub("[REDACTED_EMAIL]", ip_sanitized)

        return final_sanitized

    def measure_throughput(self, logs: List[str]) -> Dict[str, float]:
        """
        Measures the sanitization performance and throughput.
        Returns:
            Dict containing:
            - total_logs: count of processed logs
            - elapsed_seconds: execution time
            - latency_ms_per_1000_logs: milliseconds taken per 1,000 logs
            - throughput_logs_per_sec: logs processed per second
            - avg_latency_ms_per_log: average latency in ms per single log
        """
        total = len(logs)
        if total == 0:
            return {
                "total_logs": 0,
                "elapsed_seconds": 0.0,
                "latency_ms_per_1000_logs": 0.0,
                "throughput_logs_per_sec": 0.0,
                "avg_latency_ms_per_log": 0.0
            }

        start_time = time.perf_counter()
        for log in logs:
            self.sanitize(log)
        elapsed = time.perf_counter() - start_time

        avg_latency_ms = (elapsed / total) * 1000.0
        ms_per_1000 = avg_latency_ms * 1000.0
        throughput = total / elapsed if elapsed > 0 else 0.0

        return {
            "total_logs": total,
            "elapsed_seconds": round(elapsed, 4),
            "latency_ms_per_1000_logs": round(ms_per_1000, 3),
            "throughput_logs_per_sec": round(throughput, 1),
            "avg_latency_ms_per_log": round(avg_latency_ms, 4)
        }
