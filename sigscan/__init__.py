"""sigscan: zero-dependency binary toolchain fingerprinting."""
from .engine import Signature, identify, identify_file, summarize

__version__ = "0.1.0"
__all__ = ["Signature", "identify", "identify_file", "summarize"]
