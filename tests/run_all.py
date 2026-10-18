"""Run every sigscan test as a plain script (no pytest needed)."""
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import test_engine  # noqa: E402

if __name__ == "__main__":
    test_engine.test_identify_finds_upx_pe()
    test_engine.test_identify_elf()
    test_engine.test_identify_file_path()
    test_engine.test_custom_signature()
    test_engine.test_summarize_shape()
    print("ALL SIGSCAN TESTS PASSED")
