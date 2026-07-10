import json
import sys

from file_parser import analyze_file_bytes


def analyze_file(file_path):
    with open(file_path, "rb") as file_obj:
        return analyze_file_bytes(file_obj.read(), file_path)


def main():
    if len(sys.argv) != 2:
        print("Usage: python main.py <file_path>")
        return 1

    report = analyze_file(sys.argv[1])
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
