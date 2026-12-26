# Keep a log file and record crashes

Status: needs-triage
Priority: normal

## Problem

The Windows release logs nothing: after a problem on a lab PC there is nothing to look at, and a crash
message is lost ([LOGGING.md](../../../docs/LOGGING.md#current-limitations)).

## Suggested scope

Items 1 to 5 and 10 of its "Possible improvements": `warn` by default, a daily log file, a panic hook,
one `init_logging()`, a startup line, and a privacy review, since file names contain lab numbers. The
other items can wait.
