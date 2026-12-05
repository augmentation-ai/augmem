"""augmem: Python client for the augmem local memory engine."""
from .client import Memory, Hit, EngineError

__all__ = ["Memory", "Hit", "EngineError"]
__version__ = "0.1.0"
