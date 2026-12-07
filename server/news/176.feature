Add ``--replica-integrity-key FILE`` to ``devpi-server`` for authenticated
replica changelog replication through reverse proxies.  Both the primary
and every replica must be given the same file containing exactly 32 raw
bytes; a missing or wrongly sized key file aborts startup with a non-zero
exit status, and omitting the option on both sides keeps the legacy
protocol.  When enabled, each ``/+changelog/{serial}-`` request carries
a fresh random challenge and the primary signs a transcript covering the
challenge, start serial, primary UUID, HTTP status and
``X-DEVPI-SERIAL`` with HMAC-SHA256, plus per-record tags over each
change serial and raw changelog bytes.  The replica verifies the
response headers and every record before import and only commits the
contiguous verified prefix starting at the requested serial; bad,
missing, duplicated or truncated records are neither written to KeyFS nor
passed to import subscribers.  Verified records are committed
incrementally during streaming and the same checks apply with
``--no-replica-streaming``; ``202`` only updates progress.  Enabled
replicas reject unauthenticated legacy answers and only accept responses
for the UUID they are bound to, retaining the binding after rejection;
the ``primary-uuid`` in ``/+status`` persists after the first commit and
``primary-serial`` is only taken from authenticated, binding-matching
headers.
