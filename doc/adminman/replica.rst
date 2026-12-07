devpi-server replication
====================================

.. versionadded:: 2.0

The devpi-server replication protocol aims to support:

- **ongoing incremental backup**: all state changes on the primary
  are reflected in the replica with only a short delay

- **high-availability/failover**: when the primary goes down, a replica
  node can be manually configured to be the new primary.

- **faster installs**: a geographically closer replica will
  answer queries much faster than the more remote primary node.

See also :ref:`serverstatus`.

Usage
---------------------------------------------

Any regular ``devpi-server`` instance can serve as a primary.
To turn a server into a primary, enable the replication protocol by
providing the ``--role primary`` option at startup::

    devpi-server --serverdir primarydir --role primary

In order to start a replica you need to provide the root primary URL::

    devpi-server --primary-url http://url-of-primary

The primary and its replicas have to share the secret in the file specified with
``--secretfile "${DEVPISERVER_SECRETFILE}"``.

If you are testing replication and run the primary and replica on the
same host make sure you specify different server directories and ports
like this::

    # start primary in a shell
    devpi-server --serverdir primarydir --role primary

    # start replica in another shell
    devpi-server --primary-url http://localhost:3141 --port 4000 --serverdir replica

You can now connect to ``http://localhost:3141`` or ``http://localhost:4000``
interchangeably.  Specify ``--debug`` to see more output related to the
replica operations.


Authenticating changelog responses through a proxy
----------------------------------------------------

When a replica pulls the changelog through a reverse proxy or another
intermediary, a cached, replayed or tampered response could otherwise be
accepted as if it came from the primary.  The
``--replica-integrity-key FILE`` option adds end-to-end authentication to
the ``/+changelog/{serial}-`` protocol.  The option must be passed to
**both** the primary and every replica, and all sides must use the same
key file containing **exactly 32 raw bytes** (do not base64-encode the
key)::

    # create the shared 32 byte key once, for example on the primary
    umask 077
    openssl rand -out replica-integrity.key 32
    # alternatively:  head -c 32 /dev/urandom > replica-integrity.key

    # start the primary with the shared key
    devpi-server --serverdir primarydir --role primary \
        --secretfile "${DEVPISERVER_SECRETFILE}" \
        --replica-integrity-key /etc/devpi/replica-integrity.key

    # start the replica with the same key file
    devpi-server --primary-url http://primary.example.com \
        --serverdir replicadir --port 4000 \
        --secretfile "${DEVPISERVER_SECRETFILE}" \
        --replica-integrity-key /etc/devpi/replica-integrity.key

The integrity key is separate from the ``--secretfile`` secret used for
user authentication and the existing replica bearer tokens.  If the
key file cannot be read or does not contain exactly 32 bytes,
``devpi-server`` aborts startup with a non-zero exit status.  When the
option is omitted on both sides, replication behaves exactly as before
and uses the legacy protocol.  Mixing enabled and disabled sides means
the enabled replica rejects the unauthenticated answers from the other
side instead of replicating.

With the key enabled, the replica generates a fresh random challenge for
every ``/+changelog/{serial}-`` request.  The primary authenticates a
transcript binding the challenge, the requested start serial, its own
UUID, the HTTP status code and the ``X-DEVPI-SERIAL`` response header
with an HMAC-SHA256 tag, and every changelog record additionally carries
a tag over its serial number and its exact raw changelog bytes.  The
replica verifies the response headers before trusting their serial and
verifies each record before writing it.

Records are imported as a contiguous sequence starting at the requested
serial; complete and verified records are committed as soon as they are
parsed, even while a streaming response is still being received.  If a
record fails verification, a serial is missing or duplicated, or the
stream ends before its authentication marker, only the already committed
continuous prefix is retained.  The failing record and everything after
it are neither written to KeyFS nor handed to the import subscribers.
The same verification and continuity checks apply with
``--no-replica-streaming``, which uses the non-streaming response format.
A ``202 Accepted`` response only reports progress and never imports
records; its headers are authenticated as well.

An enabled replica rejects responses that carry no valid integrity
authentication, including answers from older devpi-server versions.
After the replica has bound to a primary UUID (persisted in its
``.nodeinfo`` as ``primary-uuid``), it only accepts authenticated
responses whose primary UUID matches that binding; a rejected response
leaves the existing binding untouched.  A freshly initialized replica
that has not committed a change reports an empty ``primary-uuid`` in
``/+status``; after the first committed change the bound UUID survives a
restart, and the next request resumes from the last committed serial
plus one.  The ``primary-serial`` value reported by ``/+status`` is only
taken from response headers that passed authentication and match the
binding; an already verified response header remains valid for status
even if later records in the same response turn out to be invalid.


Implemented user stories
-------------------------------------------

The devpi-server replication protocol is designed with
the following user stories in mind:

- A user wants to connect to a geographically close devpi-server
  instance (real-time "replica") and use it instead of the geographically 
  remote primary devpi-server instance. The real-time replica serves the
  same indices, releases and documentation that the primary provides.

- A user uploads to the replica server a package, documentation, test result
  or modifies an index and expects the change to be visible at the primary
  and other replicas.  The replica will proxy such operations to the primary
  and notify the user of a successful change only after the operation 
  propagated back to the replica.

- A user can repeat installations against a replica without requiring
  the primary or ``https://pypi.org`` to be online.  The replica
  carries all necessary information with itself but it will not allow 
  any modifying operations without connecting to the primary.

- A server administrator can start a devpi-server in replicating mode
  by providing a primary URL. The node will immediately start with replicating
  the primary information.  After the initial sync the replica keep
  a http connection to the primary in order to get notified immediately of any
  changes.


.. _`Developer notes`:

Developer notes
-----------------------------------------------------------

The text below is useful for a developer that needs to get more information about the status of the implementation of the replica protocol.

.. _`http relaying`:

HTTP relaying of replica server to primary
++++++++++++++++++++++++++++++++++++++++++++++++++++++++

devpi-server in replica mode serves the same API and endpoints 
as the primary server.  In general any state-changing
requests will be relayed to the primary which should in its success
code tell what serial this change refers to.  The replica server
can then return a success code to its client after
that serial has been synchronized successfully.  Other replicas
may or may not have synchronized the same change.


.. _`laptop replication`:

Laptop replication (frequent disconnects)
++++++++++++++++++++++++++++++++++++++++++++++++++++++++

The primary user story for replication as of version 2.0 is maintaining
a per-organisation multi-server install of devpi-server.  In principle,
a local per-laptop replica can use the same replication mechanisms.
As laptops are often disconnected or sleeping, the replication
pattern will look different: it will be more common to have relatively
large lists of change entries to process.

In the future, we can think about ways to minimize replication traffic by:

a) subscribing to changes based on a filter (only changes related to a user,
   certain indices, etc.)

b) only retrieving archive or documentation files into the replica
   if they are actually accessed on the laptop replica side.


Handling concurrency within the replica server
++++++++++++++++++++++++++++++++++++++++++++++++++++++++

Both primary and replica servers can handle multiple concurrent requests.
HTTP requests are run in threads and we thus need to insure that the
backend layer is thread safe and provides means for manipulating state
in an atomic way.

One particular complication is `http relaying`_ of state changes posted
to the replica.  The replication thread needs to be able to signal
the request-thread which triggered the change on the primary so that
a proper http response can be constructed.  Given a state-changing
request to the replica, we do the following:

- trigger state changing on the primary, wait for success response
  which includes the related ``SERIAL``.

- wait for the replica state serial to reach at least ``SERIAL``.

- if the wait times out we return an error result.

Note that this sequence could be interrupted at any point in time
because of a partial network disconnect or a failure between the three 
parties (replica, primary, client).  This may make it hard for the
client to know the exact result of the original state-changing operation.  

To remedy this, we may in the future consider implementing a per-server
(and maybe also per-index) view on "recent changes", and also detailing
the "local" serials and "remote serials" as well as the replica/primary
connection status, see `issue113
<https://github.com/devpi/devpi/issue/113/provide-devpi-url-status-to-retrieve>`_.


Transactional primary state changes / SQL
++++++++++++++++++++++++++++++++++++++++++++++++++++++++

Every change on the devpi-server primary side happens
with `ACID guarantees <http://en.wikipedia.org/wiki/ACID>`_
and is associated with an incrementing serial number.  
All changes to meta information happen in a transaction
carried out via ``sqlite3``.  Files are stored in the
filesystem outside of the SQL database.
