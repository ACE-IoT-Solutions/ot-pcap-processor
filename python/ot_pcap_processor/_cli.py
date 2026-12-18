"""Console entry point for the shared Rust CLI."""
import signal
import sys
from ._native import run_cli


def main():
    # Native capture loops release the GIL. Use OS signal handling so Ctrl-C and
    # broken pipes stop those loops immediately, just as in the Rust executable.
    signal.signal(signal.SIGINT, signal.SIG_DFL)
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        run_cli(sys.argv)
    except RuntimeError as error:
        print("Error: {}".format(error), file=sys.stderr)
        return 1
    return 0
