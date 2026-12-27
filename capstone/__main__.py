"""Command-line entry point: python -m capstone ...

This skeleton fixes the interface and exit codes from SPECIFICATION.md
Sections 1 and 2. It performs no analysis. Replace run() with your pipeline.
"""
import argparse
import sys

EXIT_OK = 0
EXIT_ERROR = 1        # usage or unexpected internal error
EXIT_INTEGRITY = 2    # signature, manifest schema, required files, SHA-256
EXIT_SCOPE = 3        # scope_id disagreement between manifest and scope.json


class EvidenceError(Exception):
    """Raise with exit_code=EXIT_INTEGRITY or EXIT_SCOPE and a message naming the check and file."""

    def __init__(self, message, exit_code=EXIT_INTEGRITY):
        super().__init__(message)
        self.exit_code = exit_code


class _Parser(argparse.ArgumentParser):
    def error(self, message):  # usage errors are exit 1, not argparse's default 2
        self.print_usage(sys.stderr)
        print(f"ERROR: usage: {message}", file=sys.stderr)
        sys.exit(EXIT_ERROR)


def parse_args(argv):
    parser = _Parser(prog="python -m capstone")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--evidence-dir", required=True)
    parser.add_argument("--key-file", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--seed", required=True, type=int)
    return parser.parse_args(argv)


def run(args):
    """Validate the Evidence Pack, analyse it and write the decision record.

    Write the output to a temporary file and rename it only after success
    (SPECIFICATION.md Section 2).
    """
    raise NotImplementedError("capstone pipeline not implemented yet")


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        run(args)
    except EvidenceError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:  # report, never print the key
        print(f"ERROR: internal: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
