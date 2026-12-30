#!/usr/bin/env python3
"""Count decoded voice records with demoparser2 (optional dependency).

Run with one demo for a baseline, or two demos to compare before and after.
The parser's voice results contain speech and player identifiers; this tool
only reports counts and never writes or prints those results.
"""

import argparse
import sys


def voice_count(path):
    from demoparser2 import DemoParser

    parser = DemoParser(str(path))
    if not hasattr(parser, "parse_voice"):
        raise RuntimeError(
            "This demoparser2 build does not provide parse_voice; "
            "install a build with voice support."
        )
    return len(parser.parse_voice())


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("before", help="original demo")
    ap.add_argument("after", nargs="?", help="scrubbed demo")
    args = ap.parse_args()
    try:
        before = voice_count(args.before)
        print(f"Before: {before} decoded voice records")
        if not args.after:
            return 0
        after = voice_count(args.after)
        print(f"After: {after} decoded voice records")
        print(f"voice record count preserved: {'PASS' if before == after else 'FAIL'}")
        print(
            "For .dem.zst files, use verify_sanitized.py to check silence, chat clearing "
            "and packet integrity."
        )
        return 0 if before == after else 1
    except ImportError:
        print("Install the optional dependency: python -m pip install demoparser2", file=sys.stderr)
    except Exception as exc:
        print(f"Comparison failed: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
