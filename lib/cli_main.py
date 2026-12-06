"""One workloadctl invocation: parse, configure the narration, dispatch, exit.

main(argv) turns a command line into a call of the handler its verb names and
the status that call produced. run(argv) wraps it in the ladder that maps
every typed error a handler may raise to the exit status a script sees, and
that emits the JSON failure document a --json caller is owed however the
command died.
"""
import sys
import tomllib
import traceback

import cli_log
from cli_parser import build_parser
from provisioning import ImageTransferError
from substrate import LifecycleError, ProvisionFailed
from workloadctl_core import (
    NotRoot,
    UsageError,
    WorkloadManager,
    WorkloadMasked,
    WorkloadUserNotFound,
)


def main(argv) -> int:
    """Dispatch argv to its verb's handler; the status that handler produced."""
    args = build_parser().parse_args(argv[1:])

    # One configure() for the whole process, before any handler can speak.
    #
    # Two different flags spell themselves --json. On a read verb it means "my
    # stdout is a report I print myself"; on a mutating verb it means "cli_log
    # writes the result object to stdout". Both need prose off stdout, so both
    # set quiet — but only the second may set json_mode, because json_mode is
    # what licenses cli_log to *write* a document there. Granting it to a read
    # verb puts a second JSON object on a stream that already holds a report
    # (the exit ladder's failures used to print one too), and no
    # parser downstream survives that.
    json_flag = getattr(args, "json", False)
    cli_log.configure(
        quiet=getattr(args, "quiet", False) or json_flag,
        json_mode=json_flag and getattr(args, "emits_result", False),
        command=args.command,
    )

    # Create manager
    manager = WorkloadManager()

    # Each subparser sets its own `func` default (set_defaults(func=...)), so
    # dispatch is calling whichever handler argparse resolved -- and returning
    # what it returns. Most handlers report failure by raising one of the typed
    # errors run() maps, or by calling sys.exit directly; `egress` and `pcap`
    # report theirs by RETURNING a code, and a script checking `$?` must see
    # it.
    #
    # A nonzero INT, rather than any truthy value: a handler that returns None
    # -- nearly all of them -- is a 0, and a test that stands a handler up as
    # a Mock gets a truthy Mock back, which must not become the exit status.
    handler = getattr(args, "func", None)
    if handler:
        code = handler(args, manager)
        if isinstance(code, int) and code:
            return code
        return 0
    print(f"Command '{args.command}' not yet implemented", file=sys.stderr)
    return 1


def run(argv) -> int:
    """Run main() and map library exceptions to the process exit code.

    Returns the code the process should exit with. A handler that calls
    sys.exit directly raises SystemExit through here; its code is returned as
    the process would have used it -- None as 0, an int as itself, and a
    message printed to stderr as 1, which is what the interpreter does with
    `sys.exit("message")`.

    A command that fails prints nothing more on stdout: under --json a
    mutating verb's result object is printed by the verb itself, where it
    got as far as one, and a command that could not run says why on stderr
    alone, as moathut's do (docs/INTERFACE.md).
    """
    return _run(argv)


def _run(argv) -> int:
    try:
        code = main(argv)
    except SystemExit as e:
        code = e.code
        if code is None:
            code = 0
        elif not isinstance(code, int):
            print(code, file=sys.stderr)
            code = 1
        return code
    except KeyboardInterrupt:
        print("\nInterrupted", file=sys.stderr)
        return 130
    except UsageError:
        # Message already printed by the raiser; usage errors exit 2.
        return 2
    except LifecycleError as e:
        # Diagnostic (if any) already printed by the raiser; reproduce the
        # exact returncode of the systemctl/podman invocation that failed.
        return e.returncode
    except ImageTransferError as e:
        # Backstop for `recreate`, which has no per-workload result to emit.
        # `enable` catches this itself so it can emit one.
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except ProvisionFailed:
        # Raiser prints the "✗ ..." diagnostic. Commands that need to keep going
        # (update --all tallies per-workload failures) catch it themselves; this
        # is the backstop for the ones that just need a clean nonzero exit.
        return 1
    except NotRoot as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except WorkloadMasked as e:
        print(str(e), file=sys.stderr)
        return 1
    except WorkloadUserNotFound as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except tomllib.TOMLDecodeError as e:
        # A workload.toml that does not parse is the operator's to fix, not
        # a bug: WorkloadConfig notes which file it is.
        where = (getattr(e, "__notes__", None) or ["a TOML file"])[0]
        print(f"Error: {where} does not parse: {e}", file=sys.stderr)
        return 1
    except Exception:
        # Unexpected: not one of the typed errors above, so it's likely a bug
        # in workloadctl rather than an operator/environment condition. Print
        # the full traceback (not just the message) so a bug report has
        # something to act on.
        traceback.print_exc(file=sys.stderr)
        print(
            "This looks like a workloadctl bug, not a usage error. "
            "Please re-run the command and include the traceback above in a bug report.",
            file=sys.stderr,
        )
        return 1
    return code
