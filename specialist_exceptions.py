#!/usr/bin/env python3
"""
Custom exceptions for specialist failures
"""


class SpecialistFailureException(Exception):
    """
    Raised when a specialist encounters a critical failure
    that should abort the entire audit
    """

    def __init__(self, specialist: str, error: str, batch_failures: list = None):
        self.specialist = specialist
        self.error = error
        self.batch_failures = batch_failures or []

        message = f"Specialist '{specialist}' failed: {error}"
        if batch_failures:
            message += f" ({len(batch_failures)} batch(es) failed)"

        super().__init__(message)

    def to_dict(self):
        """Convert to dict for JSON serialization"""
        return {
            "specialist": self.specialist,
            "error": self.error,
            "batch_failures": self.batch_failures,
            "failure_type": "specialist_failure",
        }
