"""Allow running `python -m ah_eval_guard --demo` directly."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
