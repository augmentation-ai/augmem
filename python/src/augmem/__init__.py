"""augmem: Python client for the augmem local memory engine."""
from .client import (
    FEEDBACK_OUTCOMES,
    TYPED_KINDS,
    EngineError,
    Hit,
    Memory,
    Receipt,
    Record,
    TypedMatch,
    TypedRecord,
    export_markdown,
    import_markdown,
    init_shim,
    list_records,
    match_records,
    rate_record,
    save_record,
)

__all__ = [
    "Memory",
    "Hit",
    "Receipt",
    "Record",
    "EngineError",
    "TypedRecord",
    "TypedMatch",
    "TYPED_KINDS",
    "FEEDBACK_OUTCOMES",
    "save_record",
    "list_records",
    "match_records",
    "rate_record",
    "import_markdown",
    "export_markdown",
    "init_shim",
]
__version__ = "0.3.2"
