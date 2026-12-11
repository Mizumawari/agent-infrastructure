"""Entry point kept for deployment compatibility: `python3 infra.py --db PATH`."""
from agentinfra.cli import main
from agentinfra.store import Conflict, Forbidden, Store  # noqa: F401 - backward-compatible imports

if __name__ == "__main__":
    main()
