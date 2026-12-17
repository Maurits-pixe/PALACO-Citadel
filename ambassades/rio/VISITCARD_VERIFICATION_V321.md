# RIO VisitCard v32.1 — Constitutional Service Isolation & Private Database Ownership

GO-13: DRAFT / HOLD / DENY. POSIX-only service boundary candidate.

The service opens and closes its own fixed existing SQLite database in
a canonical 0700 directory owned by its effective UID. Database and
preprovisioned lock file must be regular 0600 files, single hard link,
no symlink; existing SQLite sidecars receive the same checks.
A nonblocking exclusive flock on the pinned lock serializes cooperating
service calls. No arbitrary SQL, caller DB connection, file creation,
network or private signing key accepted. Signed ownership attestation
binds effective UID, directory/database/lock device and inode, exact
v32.0 activation, migration and schema hashes, federation and independent
service witness pair. Existing v32.0 per-event permits remain mandatory.
Each service request verifies all current runtime history, checks the
attestation and calls the existing atomic writer. Inputs are privately
captured with the existing bounded stable-producer protocol.

Not an OS sandbox or proof of exclusive database ownership against
same-UID/root processes. The directory ancestry, service process and
caller-authenticated pins must be trusted; SQLite opens by pathname,
so hostile path races are not comprehensively prevented. flock is
cooperative and is not SQLite's own write lock. The service attestation
read and runtime append are separate transactions under that lock;
noncooperating administrative writes remain outside the boundary.
Actual service UID provisioning, IPC authorization, OS ACLs/sandbox,
Windows equivalent, and independent external publication remain open.
No production service installed, no live external services, no merge
or operational activation. Tests are file-backed and use synthetic keys.
