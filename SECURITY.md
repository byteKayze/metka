# Safety model

METKA is a local tool. No telemetry, service access or external commands.
It does not use a destructive overwrite on file moves. It does not recursively
rename directories. It refuses to modify until the explicitly reviewed plan
matches the same content and file identity.

Known boundary: a malicious concurrently writable directory can alter the
namespace between validation and OS move. Do not run METKA on attacker-
controlled folders or a filesystem that lacks the required atomic no-replace
operation. A checksum is not a signature. Process-interruption recovery is
tested; power-loss resilience is not certified. Back up important files.

An interrupted or blocked transaction should be inspected with status/audit
and recovered only after conflicting unrelated filesystem entries have been
moved out of the way by their owner. Keep its transaction directory.
