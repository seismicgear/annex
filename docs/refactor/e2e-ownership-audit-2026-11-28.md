# E2E process ownership repair — November 28, 2026

## Reproduced failure

At main `c89600d6ea80ecf45bcb6af448299a2be75a552a`, `stop_server`
in `scripts/e2e-server.sh` signalled every listener on its configured port,
including a listener for which it had no PID file. It also recursively deleted
the directory named by `/tmp/annex-e2e-server.dbdir` without evidence that the
directory belonged to the harness. `start_server` called this cleanup before
checking whether it owned the port.

An isolated reproduction created a listener and an unrelated sentinel directory,
then supplied those resources to the original helper. `stop_server` returned zero,
terminated the listener and deleted the sentinel. The test harness owned both
resources; no existing shared server, database or production process was used.
Three regression cases fail on the original script: preserving an unowned
listener during stop, preserving it during start, and preserving a process and
directory named by legacy pointers alone.

The old regression suite explicitly expected an unowned listener to be killed.
Its own setup and cleanup also signalled every process associated with a fixed
port, including connected clients. `CLAUDE.md` and the UI audit's comments
described the same behavior as the way to recover the port. Those expectations
and active instructions are corrected with the implementation.

## Intended behavior and repair

The owner's November 28 recursive audit direction authorizes process control
only for owned jobs or jobs covered by actual authority. A port number, a PID
pointer or a temporary-directory path alone does not supply that authority.

The harness now records the process it actually launches, its start identity,
the canonical checkout, a fresh run token, the exact database path and the
directory's device/inode identity. The process must retain its issued launch
context. The database must retain its matching marker and original directory
identity. Both legacy pointer files must agree with that receipt before normal
shutdown or recursive cleanup. A missing, altered or foreign receipt causes an
explicit error and preserves the resources. If recording a fresh launch fails,
recovery checks that launch's process identity/token and the directory identity
captured before launch, then removes only its own unchanged metadata writes.
Existing or changed records remain intact.

On Linux, shutdown uses a PID file descriptor when available, so escalation
continues to refer to the same process even if the numeric PID is later reused.
Start/stop/restart state changes are serialized. The server does not inherit the
lifecycle lock. An unowned listener is left running and startup stops before
the builds. The existing health check still requires the actual listener PID
to match the launched PID. The existing UI-audit lock remains in force.

The original `/tmp/annex-e2e-server.pid` and `.dbdir` interfaces remain for their
browser consumers. The new receipt is
`/tmp/annex-e2e-server.pid.owner.json`. Legacy records without a receipt are
preserved for their original owner to inspect; they are not automatically
adopted, killed or deleted. The lifecycle uses Python 3's `fcntl` locking and the
existing `lsof` dependency. It does not add a `flock` executable requirement to
ordinary start/stop/restart on Linux or macOS; the separate UI audit retains its
existing executable dependency. macOS execution was not available for this
local verification.

Independent review of the first local repair identified two defects in its
failure path: raw-PID cleanup after a failed receipt, and partial metadata writes
that could remain without a receipt. That version was not published. The shell's
raw-PID fallback is removed, records are created without replacing existing
paths, and rollback validates exact created inodes/contents before removing
them. The reviewer also identified the new `flock` executable requirement; the
lifecycle now obtains its lock through Python instead.

## Attribution and source propagation

- [`cd1757f8`](https://github.com/seismicgear/annex/commit/cd1757f8d4163ea11c05865a87916017c4549a5d),
  April 3, introduced the port-based termination. The commit author is Claude
  and the message includes its Claude session URL.
- [`ceec1df8`](https://github.com/seismicgear/annex/commit/ceec1df8ccfad1ee257103ca3b705050f3fe5bb3),
  April 3, added cleanup based on the unvalidated database pointer, with the
  same direct author/session attribution.
- [`207f690f`](https://github.com/seismicgear/annex/commit/207f690fa1d2e13636fa1341cdd165865a2476eb),
  August 30, fixed a separate false-readiness defect, but made unowned-listener
  termination reliable and added tests requiring that behavior. It has Claude
  author, Claude Opus 5 coauthor and session evidence.

These dates precede the initial 30-day priority window. The behavior remained
active at the captured current main. The evidence establishes the operational
defect and attribution; it does not establish deliberate intent.

## Verification scope

The focused suite exercises the actual shell entrypoints and ownership helper
with dynamically allocated ports and only processes it creates. Controls cover
unowned listeners and connected clients, normal owned shutdown, forged PID and
database pointers, stale process identity, different checkouts, replaced or
symlinked directories, missing ownership markers, exited owned processes, the
audit lock and the lifecycle lock. A normal start/restart/stop case executes the
actual receipt and HTTP-health path with bounded compiler stand-ins. Additional
checks force a partial metadata-write failure, an early server exit followed by
a successful new start, and an environment without the `flock` executable. The
18 checks passed on Linux. This is verification of the harness lifecycle, not a
Rust build or installed-desktop acceptance result.

The shell wrapper keeps the existing `scripts/test-all.sh` and CI entrypoint.
The test harness retains its own process handles and never clears a shared port.
The exact baseline observations, failed regression output and introducing
patches are retained under
[`evidence/e2e-ownership-20261128/`](evidence/e2e-ownership-20261128/).

## Related policy review

The October 21 contributor-ownership correction remains present in current main.
`CONTRIBUTING.md` is also byte-identical at the captured heads of open PRs 339,
347 and 349. No additional contributor veto was established in those files.
This repair changes no license, contributor-assignment agreement or product
architecture. The open commercial release and other existing PRs remain separate
workstreams; this engineering-harness repair does not qualify their installers.
