"""Run directly from a checkout."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))
from agent_rewind.__main__ import main  # noqa: E402

if __name__ == "__main__":
    main()
