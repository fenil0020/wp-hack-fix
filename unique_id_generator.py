"""
Centralized Unique ID Generator for WordPress Security Audit System

This module provides a thread-safe, collision-resistant ID generation system
that ensures unique IDs across all scan agents and phases.

Author: Security Audit System
Created: 2025-11-12
"""

import threading
from collections import defaultdict
from typing import Dict, Set


class UniqueIDGenerator:
    """
    Thread-safe unique ID generator with collision detection and prevention.

    Features:
    - Thread-safe counter using threading.Lock
    - Collision detection across all agents
    - Namespace support for different ID types (ADD, SQL, XSS, etc.)
    - Audit trail of all generated IDs
    - Validation methods to detect duplicates

    Usage:
        generator = UniqueIDGenerator()
        issue_id = generator.generate_id("ADD")  # Returns "ADD-001"
        issue_id = generator.generate_id("SQL")  # Returns "SQL-001"
    """

    def __init__(self):
        """Initialize the ID generator with thread-safe counters."""
        # Thread-safe lock for atomic operations
        self._lock = threading.Lock()

        # Counter for each namespace (ADD, SQL, XSS, etc.)
        self._counters: Dict[str, int] = defaultdict(int)

        # Set of all generated IDs for collision detection
        self._generated_ids: Set[str] = set()

        # Audit trail: maps ID to metadata (timestamp, agent, file)
        self._audit_trail: Dict[str, dict] = {}

    def generate_id(self, namespace: str = "ADD", metadata: dict = None) -> str:
        """
        Generate a unique ID in the specified namespace.

        Args:
            namespace: The ID prefix (e.g., "ADD", "SQL", "XSS")
            metadata: Optional metadata to associate with this ID
                     (e.g., {"agent": "semgrep", "file": "upload.php"})

        Returns:
            A unique ID string (e.g., "ADD-001")

        Raises:
            ValueError: If namespace is empty or invalid
        """
        if not namespace or not namespace.strip():
            raise ValueError("Namespace cannot be empty")

        namespace = namespace.strip().upper()

        with self._lock:
            # Increment counter for this namespace
            self._counters[namespace] += 1
            counter = self._counters[namespace]

            # Generate ID with zero-padded counter
            issue_id = f"{namespace}-{counter:03d}"

            # Collision check (should never happen, but defensive programming)
            if issue_id in self._generated_ids:
                # This should be impossible with proper locking, but handle it
                raise RuntimeError(
                    f"CRITICAL: ID collision detected for {issue_id}. "
                    f"This indicates a serious bug in the ID generator."
                )

            # Register the ID
            self._generated_ids.add(issue_id)

            # Store audit trail
            self._audit_trail[issue_id] = {
                "namespace": namespace,
                "counter": counter,
                "metadata": metadata or {},
            }

            return issue_id

    def is_id_used(self, issue_id: str) -> bool:
        """
        Check if an ID has been generated.

        Args:
            issue_id: The ID to check

        Returns:
            True if ID exists, False otherwise
        """
        with self._lock:
            return issue_id in self._generated_ids

    def get_generated_count(self, namespace: str = None) -> int:
        """
        Get the count of generated IDs.

        Args:
            namespace: Optional namespace to count. If None, returns total count.

        Returns:
            Number of generated IDs
        """
        with self._lock:
            if namespace:
                return self._counters.get(namespace.upper(), 0)
            return len(self._generated_ids)

    def validate_no_duplicates(self, issues: list) -> tuple[bool, list]:
        """
        Validate that a list of issues has no duplicate IDs.

        Args:
            issues: List of issue dictionaries with 'id' field

        Returns:
            Tuple of (is_valid, list_of_duplicates)
            - is_valid: True if no duplicates found
            - list_of_duplicates: List of duplicate IDs found
        """
        seen_ids = set()
        duplicates = []

        for issue in issues:
            issue_id = issue.get("id")
            if not issue_id:
                continue

            if issue_id in seen_ids:
                duplicates.append(issue_id)
            else:
                seen_ids.add(issue_id)

        return (len(duplicates) == 0, duplicates)

    def reset(self):
        """
        Reset the ID generator (DANGER: Use only in tests).

        This clears all counters and generated IDs. Should ONLY be used
        in test environments, never in production.
        """
        with self._lock:
            self._counters.clear()
            self._generated_ids.clear()
            self._audit_trail.clear()

    def get_stats(self) -> dict:
        """
        Get statistics about ID generation.

        Returns:
            Dictionary with statistics:
            - total_ids: Total number of IDs generated
            - by_namespace: Count per namespace
            - namespaces: List of all namespaces used
        """
        with self._lock:
            return {
                "total_ids": len(self._generated_ids),
                "by_namespace": dict(self._counters),
                "namespaces": sorted(self._counters.keys()),
            }

    def __repr__(self) -> str:
        """String representation of the generator."""
        stats = self.get_stats()
        return f"UniqueIDGenerator(total_ids={stats['total_ids']}, namespaces={stats['namespaces']})"
