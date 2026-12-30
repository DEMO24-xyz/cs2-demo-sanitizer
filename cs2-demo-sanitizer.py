"""Sanitize voice and player text chat in CS2 SourceTV demos."""

import argparse
import struct
import sys
from pathlib import Path

from cramjam import DecompressionError
from zstandard import ZstdError

from cs2_demo_sanitizer.demo import run


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        if message.startswith("unrecognized arguments:"):
            message = "unrecognized arguments"
        super().error(message)


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument("source", nargs="?", help="input Zstandard archive, or HTTPS URL")
    parser.add_argument(
        "--url-stdin", action="store_true", help="read an HTTPS URL from standard input"
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true")
    mode.add_argument("-o", "--output", help="new .dem.zst file")
    args = parser.parse_args()
    if args.output is not None:
        if "://" in args.output:
            parser.error("output must be a local file")
        args.output = Path(args.output)
    if bool(args.source) == args.url_stdin:
        parser.error("provide exactly one source or --url-stdin")
    if args.url_stdin:
        source = sys.stdin.readline(65537)
        if not source or len(source) > 65536 or sys.stdin.read(1):
            parser.error("standard input must contain exactly one HTTPS URL")
        source = source.rstrip("\r\n")
        if not source.lower().startswith("https://"):
            parser.error("standard input must contain an HTTPS URL")
    else:
        source = args.source
        stripped = source.strip()
        if stripped.lower().startswith("https://"):
            source = stripped
    try:
        summary = run(source, args.output)
    except (OSError, ValueError, DecompressionError, ZstdError, struct.error) as error:
        message = str(error)
        if isinstance(source, str) and "?" in source and source in message:
            message = "unable to open input source"
        parser.error(message)
    verb = "Found" if args.dry_run else "Sanitized"
    print(f"{verb} {summary.messages:,} voice and chat messages in {summary.affected:,} frames.")
    if summary.messages:
        print(f"First and last affected ticks: {summary.first}, {summary.last}")
    if args.output:
        print(f"Saved {args.output}")


if __name__ == "__main__":
    main()
