import json
import sys

sys.path.insert(0, ".")

from src.pipeline import run


def main() -> None:
    if len(sys.argv) < 3:
        print(
            "Usage: python scripts/demo_cli.py "
            "<package> <pypi|npm|go|crates.io> [version]"
        )
        raise SystemExit(2)
    name = sys.argv[1]
    ecosystem = sys.argv[2]
    version = sys.argv[3] if len(sys.argv) > 3 else None
    print(json.dumps(run(name, ecosystem, version).model_dump(mode="json"), indent=2))


if __name__ == "__main__":
    main()
