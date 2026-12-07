"""Tests for the ``--replica-integrity-key`` authenticated replication.

The tests exercise:

* key file configuration and startup validation;
* the HMAC challenge/response protocol on the primary view;
* per-record verification, continuity and truncation handling on the
  replica side (streaming and non-streaming framing);
* rejection of unauthenticated/old answers and UUID binding retention;
* persistence of the primary UUID across restarts and the
  ``/+status`` ``primary-uuid`` / ``primary-serial`` semantics;
* a real subprocess primary/replica pair with the shared key, both with
  the default streaming protocol and with ``--no-replica-streaming``.
"""
from devpi_server.fileutil import dumps
from devpi_server.fileutil import loads
from devpi_server.log import threadlog
from devpi_server.replica import H_EXPECTED_MASTER_ID
from devpi_server.replica import H_EXPECTED_PRIMARY_ID
from devpi_server.replica import H_MASTER_UUID
from devpi_server.replica import H_PRIMARY_UUID
from devpi_server.replica import H_REPLICA_CHALLENGE
from devpi_server.replica import H_REPLICA_INTEGRITY
from devpi_server.replica import H_REPLICA_INTEGRITY_VERSION
from devpi_server.replica import H_REPLICA_UUID
from devpi_server.replica import REPLICA_CONTENT_TYPE
from devpi_server.replica import REPLICA_INTEGRITY_END_MARKER
from devpi_server.replica import ReplicaIntegrityError
from devpi_server.replica import ReplicaIntegritySigner
from devpi_server.replica import iter_verified_changelog_records
from devpi_server.replica import new_replica_challenge
from devpi_server.replica import verify_replica_integrity_headers
import base64
import io
import json
import pytest
import secrets
import shutil
import socket
import subprocess
import sys
import time


pytestmark = [
    pytest.mark.notransaction,
    pytest.mark.timeout(180),
]

FIXED_CHALLENGE = "0123456789abcdef" * 4
PRIMARY_UUID = "primary-uuid-aaaa"
BOUND_UUID = "bound-uuid-bbbb"
OTHER_UUID = "other-uuid-cccc"


@pytest.fixture
def integrity_key(tmp_path):
    key = secrets.token_bytes(32)
    path = tmp_path / "replica-integrity.key"
    path.write_bytes(key)
    path.chmod(0o600)
    return path, key


@pytest.fixture
def fixed_challenge(monkeypatch):
    monkeypatch.setattr(
        "devpi_server.replica.new_replica_challenge",
        lambda: FIXED_CHALLENGE)
    return FIXED_CHALLENGE


def make_replica_secret_file(path):
    secret = path / "testserver.secret"
    if not secret.exists():
        secret.write_bytes(base64.b64encode(secrets.token_bytes(32)))
        secret.chmod(0o600)
    return str(secret)


def raw_changelog_entries(xom, serials):
    result = []
    with xom.keyfs._storage.get_connection() as conn:
        for serial in serials:
            result.append((serial, conn.get_raw_changelog_entry(serial)))
    return result


def build_authenticated_body(key, *, challenge, start_serial, primary_uuid,
                             records, marker=True):
    """Build a signed authenticated changelog body for ``records``."""
    signer = ReplicaIntegritySigner(
        key,
        challenge=challenge,
        start_serial=start_serial,
        primary_uuid=primary_uuid)
    out = io.BytesIO()
    for serial, raw in records:
        out.write(dumps(serial))
        out.write(dumps(raw))
        out.write(dumps(signer.record_tag(serial, raw)))
    if marker:
        out.write(dumps(REPLICA_INTEGRITY_END_MARKER))
    return out.getvalue(), signer


def signed_headers(key, *, challenge, start_serial, primary_uuid,
                   status_code, devpi_serial):
    signer = ReplicaIntegritySigner(
        key,
        challenge=challenge,
        start_serial=start_serial,
        primary_uuid=primary_uuid)
    headers = {
        H_PRIMARY_UUID: primary_uuid,
        H_MASTER_UUID: primary_uuid,
        "X-DEVPI-SERIAL": str(devpi_serial),
    }
    headers.update(signer.sign_headers(status_code, devpi_serial))
    return headers


# ---------------------------------------------------------------------------
# configuration / startup
# ---------------------------------------------------------------------------

class TestIntegrityKeyConfig:
    def test_option_parsed(self, tmp_path):
        from devpi_server.config import get_pluginmanager
        from devpi_server.config import parseoptions

        keyfile = tmp_path / "key"
        keyfile.write_bytes(b"k" * 32)
        config = parseoptions(
            get_pluginmanager(),
            ["devpi-server", "--replica-integrity-key", str(keyfile)])
        assert config.args.replica_integrity_key == str(keyfile)
        assert config.replica_integrity_key == b"k" * 32

    def test_option_default_none(self):
        from devpi_server.config import get_pluginmanager
        from devpi_server.config import parseoptions

        config = parseoptions(get_pluginmanager(), ["devpi-server"])
        assert config.args.replica_integrity_key is None
        assert config.replica_integrity_key is None

    @pytest.mark.parametrize("size", [0, 1, 31, 33, 64])
    def test_wrong_size_fatal(self, tmp_path, size):
        from devpi_server.config import get_pluginmanager
        from devpi_server.config import parseoptions
        from devpi_server.main import Fatal

        keyfile = tmp_path / "bad.key"
        keyfile.write_bytes(b"x" * size)
        config = parseoptions(
            get_pluginmanager(),
            ["devpi-server", "--replica-integrity-key", str(keyfile)])
        with pytest.raises(Fatal, match="exactly 32 raw bytes"):
            config.replica_integrity_key  # noqa: B018

    def test_missing_file_fatal(self, tmp_path):
        from devpi_server.config import get_pluginmanager
        from devpi_server.config import parseoptions
        from devpi_server.main import Fatal

        keyfile = tmp_path / "missing.key"
        config = parseoptions(
            get_pluginmanager(),
            ["devpi-server", "--replica-integrity-key", str(keyfile)])
        with pytest.raises(Fatal, match="Could not read replica integrity key"):
            config.replica_integrity_key  # noqa: B018

    def test_main_exits_nonzero_for_bad_key(self, tmp_path):
        from devpi_server.main import main

        serverdir = tmp_path / "server"
        rc = main([
            "devpi-server",
            "--serverdir", str(serverdir),
            "--replica-integrity-key", str(tmp_path / "nope.key"),
        ])
        assert rc == 1

    def test_main_exits_nonzero_for_wrong_size(self, tmp_path):
        from devpi_server.main import main

        keyfile = tmp_path / "bad.key"
        keyfile.write_bytes(b"too-short")
        serverdir = tmp_path / "server"
        rc = main([
            "devpi-server",
            "--serverdir", str(serverdir),
            "--replica-integrity-key", str(keyfile),
        ])
        assert rc == 1


# ---------------------------------------------------------------------------
# cryptographic protocol primitives
# ---------------------------------------------------------------------------

class TestIntegrityProtocol:
    def test_challenge_is_random_hex(self):
        challenges = {new_replica_challenge() for _ in range(10)}
        assert len(challenges) == 10
        for challenge in challenges:
            assert len(challenge) == 64
            int(challenge, 16)

    def test_header_mac_roundtrip(self, integrity_key):
        _path, key = integrity_key
        headers = signed_headers(
            key,
            challenge=FIXED_CHALLENGE,
            start_serial=3,
            primary_uuid=PRIMARY_UUID,
            status_code=200,
            devpi_serial=10)
        uuid, serial = verify_replica_integrity_headers(
            key, headers, status_code=200,
            challenge=FIXED_CHALLENGE, start_serial=3)
        assert uuid == PRIMARY_UUID
        assert serial == 10

    @pytest.mark.parametrize("mutation", [
        "wrong_challenge",
        "wrong_start",
        "wrong_uuid",
        "wrong_status",
        "wrong_serial",
        "wrong_key",
        "bad_mac",
        "missing_version",
        "missing_mac",
    ])
    def test_header_mac_rejects_mutations(self, integrity_key, mutation):
        _path, key = integrity_key
        kwargs = dict(
            challenge=FIXED_CHALLENGE,
            start_serial=3,
            primary_uuid=PRIMARY_UUID,
            status_code=200,
            devpi_serial=10)
        other_key = secrets.token_bytes(32)
        verify_key = key
        if mutation == "wrong_key":
            verify_key = other_key
        headers = signed_headers(key, **kwargs)
        if mutation == "wrong_challenge":
            challenge = "f" * 64
        else:
            challenge = FIXED_CHALLENGE
        start_serial = 9 if mutation == "wrong_start" else 3
        if mutation == "wrong_uuid":
            headers[H_PRIMARY_UUID] = OTHER_UUID
            headers[H_MASTER_UUID] = OTHER_UUID
        if mutation == "wrong_status":
            status = 202
        else:
            status = 200
        if mutation == "wrong_serial":
            headers["X-DEVPI-SERIAL"] = "11"
        if mutation == "bad_mac":
            headers[H_REPLICA_INTEGRITY] = "00" * 32
        if mutation == "missing_version":
            del headers[H_REPLICA_INTEGRITY_VERSION]
        if mutation == "missing_mac":
            del headers[H_REPLICA_INTEGRITY]
        with pytest.raises(ReplicaIntegrityError):
            verify_replica_integrity_headers(
                verify_key, headers, status_code=status,
                challenge=challenge, start_serial=start_serial)

    def test_record_stream_verifies_contiguous_records(self, integrity_key):
        _path, key = integrity_key
        records = [(0, dumps(({"a": 1}, []))),
                   (1, dumps(({"b": 2}, []))),
                   (2, dumps(({"c": 3}, [])))]
        body, _signer = build_authenticated_body(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, records=records)
        out = list(iter_verified_changelog_records(
            io.BytesIO(body), key,
            challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID))
        assert [serial for serial, _changes, _raw in out] == [0, 1, 2]
        assert [changes for _s, changes, _r in out] == [
            {"a": 1}, {"b": 2}, {"c": 3}]

    def test_record_stream_rejects_bad_tag(self, integrity_key):
        _path, key = integrity_key
        records = [(0, dumps(({"a": 1}, []))),
                   (1, dumps(({"b": 2}, [])))]
        body, signer = build_authenticated_body(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, records=records)
        # rebuild record 1 with a tag over different content
        corrupted = io.BytesIO()
        corrupted.write(dumps(0))
        corrupted.write(dumps(records[0][1]))
        corrupted.write(dumps(signer.record_tag(0, records[0][1])))
        raw1 = dumps(({"b": 2}, []))
        corrupted.write(dumps(1))
        corrupted.write(dumps(raw1 + b"tampered"))
        corrupted.write(dumps(signer.record_tag(1, raw1)))
        corrupted.write(dumps(REPLICA_INTEGRITY_END_MARKER))
        records_seen = []
        with pytest.raises(ReplicaIntegrityError, match="record authentication failed for serial 1"):
            for serial, changes, raw in iter_verified_changelog_records(
                    io.BytesIO(corrupted.getvalue()), key,
                    challenge=FIXED_CHALLENGE, start_serial=0,
                    primary_uuid=PRIMARY_UUID):
                records_seen.append(serial)
        # the verified prefix is yielded before the failure
        assert records_seen == [0]

    @pytest.mark.parametrize("served_serials,expected_seen,match", [
        ([0, 2], [0], "missing changelog serial"),
        ([0, 1, 1], [0, 1], "duplicate changelog serial"),
    ])
    def test_record_stream_rejects_gaps_and_duplicates(
            self, integrity_key, served_serials, expected_seen, match):
        _path, key = integrity_key
        records = [(serial, dumps(({str(serial): True}, [])))
                   for serial in served_serials]
        body, _ = build_authenticated_body(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, records=records)
        seen = []
        with pytest.raises(ReplicaIntegrityError, match=match):
            for serial, _changes, _raw in iter_verified_changelog_records(
                    io.BytesIO(body), key,
                    challenge=FIXED_CHALLENGE, start_serial=0,
                    primary_uuid=PRIMARY_UUID):
                seen.append(serial)
        assert seen == expected_seen

    def test_record_stream_rejects_truncation_without_marker(self, integrity_key):
        _path, key = integrity_key
        records = [(0, dumps(({"a": 1}, []))),
                   (1, dumps(({"b": 2}, [])))]
        body, _ = build_authenticated_body(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, records=records, marker=False)
        seen = []
        with pytest.raises(ReplicaIntegrityError, match="end marker"):
            for serial, _c, _r in iter_verified_changelog_records(
                    io.BytesIO(body), key,
                    challenge=FIXED_CHALLENGE, start_serial=0,
                    primary_uuid=PRIMARY_UUID):
                seen.append(serial)
        assert seen == [0, 1]

    def test_signer_requires_32_byte_key(self):
        with pytest.raises(ReplicaIntegrityError):
            ReplicaIntegritySigner(
                b"short", challenge=FIXED_CHALLENGE,
                start_serial=0, primary_uuid=PRIMARY_UUID)


# ---------------------------------------------------------------------------
# primary view over the real WSGI app
# ---------------------------------------------------------------------------

@pytest.fixture
def primary_integrity_app(makexom, maketestapp, secretfile, integrity_key):
    import itsdangerous

    key_path, key = integrity_key
    xom = makexom([
        "--role", "primary",
        "--secretfile", secretfile,
        "--argon2-memory-cost", "8",
        "--argon2-parallelism", "1",
        "--argon2-time-cost", "1",
        "--replica-integrity-key", str(key_path),
    ])
    app = maketestapp(xom)
    primary_uuid = xom.config.get_primary_uuid()
    token = itsdangerous.TimedSerializer(
        xom.config.get_replica_secret()).dumps("replica-uuid-1")
    app.set_header_default(H_REPLICA_UUID, "replica-uuid-1")
    app.set_header_default(H_EXPECTED_MASTER_ID, primary_uuid)
    app.set_header_default(H_EXPECTED_PRIMARY_ID, primary_uuid)
    app.set_header_default("Authorization", f"Bearer {token}")
    return app, xom, key, primary_uuid


class TestPrimaryIntegrityView:
    def _add_users(self, xom, *names):
        with xom.keyfs.write_transaction():
            for name in names:
                xom.model.create_user(name, "password")

    def test_signed_nonstreaming_response(self, primary_integrity_app):
        app, xom, key, uuid = primary_integrity_app
        self._add_users(xom, "alice", "bob")
        latest = xom.keyfs.get_current_serial()

        r = app.get(
            "/+changelog/0-",
            headers={H_REPLICA_CHALLENGE: FIXED_CHALLENGE,
                     "Accept": "*/*"})
        assert r.status_code == 200
        assert r.headers[H_REPLICA_INTEGRITY_VERSION] == "1"
        auth_uuid, serial = verify_replica_integrity_headers(
            key, r.headers, status_code=200,
            challenge=FIXED_CHALLENGE, start_serial=0)
        assert auth_uuid == uuid
        assert serial == latest

        records = list(iter_verified_changelog_records(
            io.BytesIO(r.body), key,
            challenge=FIXED_CHALLENGE, start_serial=0, primary_uuid=uuid))
        assert [s for s, _c, _r in records] == list(range(0, latest + 1))
        all_changes_text = b"".join(
            dumps(changes) for _s, changes, _r in records)
        assert b"alice" in all_changes_text
        assert b"bob" in all_changes_text

    def test_signed_streaming_response(self, primary_integrity_app):
        app, xom, key, uuid = primary_integrity_app
        self._add_users(xom, "carol")
        latest = xom.keyfs.get_current_serial()

        r = app.get(
            "/+changelog/0-",
            headers={H_REPLICA_CHALLENGE: FIXED_CHALLENGE,
                     "Accept": REPLICA_CONTENT_TYPE})
        assert r.status_code == 200
        assert r.headers["Content-Type"] == REPLICA_CONTENT_TYPE
        auth_uuid, serial = verify_replica_integrity_headers(
            key, r.headers, status_code=200,
            challenge=FIXED_CHALLENGE, start_serial=0)
        assert auth_uuid == uuid
        assert serial == latest
        records = list(iter_verified_changelog_records(
            io.BytesIO(r.body), key,
            challenge=FIXED_CHALLENGE, start_serial=0, primary_uuid=uuid))
        assert [s for s, _c, _r in records] == list(range(0, latest + 1))
        assert b"carol" in b"".join(dumps(c) for _s, c, _r in records)

    def test_request_without_challenge_uses_legacy_body(
            self, primary_integrity_app):
        app, xom, key, uuid = primary_integrity_app
        self._add_users(xom, "dave")
        r = app.get("/+changelog/0-", headers={"Accept": "*/*"})
        assert r.status_code == 200
        assert H_REPLICA_INTEGRITY not in r.headers
        data = loads(r.body)
        assert isinstance(data, list)
        assert data[0][0] == 0

    def test_signed_202_when_wait_times_out(self, primary_integrity_app, monkeypatch):
        app, xom, key, uuid = primary_integrity_app
        # a request for the next serial blocks up to MAX_REPLICA_BLOCK_TIME;
        # shrink it so the primary answers 202 immediately
        monkeypatch.setattr(
            "devpi_server.replica.PrimaryChangelogRequest.MAX_REPLICA_BLOCK_TIME",
            0.01)
        next_serial = xom.keyfs.get_next_serial()
        r = app.get(
            f"/+changelog/{next_serial}-",
            headers={H_REPLICA_CHALLENGE: FIXED_CHALLENGE,
                     "Accept": "*/*"},
            expect_errors=True)
        assert r.status_code == 202
        assert r.headers[H_REPLICA_INTEGRITY_VERSION] == "1"
        auth_uuid, serial = verify_replica_integrity_headers(
            key, r.headers, status_code=202,
            challenge=FIXED_CHALLENGE, start_serial=next_serial)
        assert auth_uuid == uuid
        assert serial == xom.keyfs.get_current_serial()

    def test_far_future_serial_is_404(self, primary_integrity_app):
        app, xom, key, uuid = primary_integrity_app
        future = xom.keyfs.get_next_serial() + 5
        r = app.get(
            f"/+changelog/{future}-",
            headers={H_REPLICA_CHALLENGE: FIXED_CHALLENGE,
                     "Accept": "*/*"},
            expect_errors=True)
        assert r.status_code == 404


# ---------------------------------------------------------------------------
# replica client state machine with mocked HTTP
# ---------------------------------------------------------------------------

@pytest.fixture
def integrity_rt(makexom, http, monkeypatch, integrity_key, secretfile):
    key_path, key = integrity_key
    xom = makexom([
        "--primary-url", "http://localhost",
        "--secretfile", secretfile,
        "--argon2-memory-cost", "8",
        "--argon2-parallelism", "1",
        "--argon2-time-cost", "1",
        "--replica-integrity-key", str(key_path),
    ])
    rt = xom.replica_thread
    monkeypatch.setattr(rt, "http", http)
    rt.log = threadlog
    rt.initial_fetch = False
    subscriber_calls = []
    original_subscriber = xom.keyfs._import_subscriber

    def spy(serial, changes):
        subscriber_calls.append(serial)
        return original_subscriber(serial, changes)

    xom.keyfs._import_subscriber = spy
    return rt, xom, http, key, subscriber_calls


@pytest.fixture
def source_xom(makexom):
    xom = makexom([])
    return xom


def add_source_users(source_xom, *names):
    # one transaction per user so each user gets its own changelog serial
    for name in names:
        with source_xom.keyfs.write_transaction():
            source_xom.model.create_user(name, "password")


def replica_user_exists(replica_xom, name):
    with replica_xom.keyfs.read_transaction():
        return replica_xom.model.get_user(name) is not None


def mock_signed_reply(http, url, key, *, challenge, start_serial, uuid,
                      records, status=200, head_serial=None,
                      content_type="application/octet-stream",
                      body=None, headers_extra=None):
    if head_serial is None:
        head_serial = records[-1][0] if records else start_serial
    if body is None:
        body, _signer = build_authenticated_body(
            key, challenge=challenge, start_serial=start_serial,
            primary_uuid=uuid, records=records)
    headers = signed_headers(
        key, challenge=challenge, start_serial=start_serial,
        primary_uuid=uuid, status_code=status, devpi_serial=head_serial)
    headers["Content-Type"] = content_type
    if headers_extra:
        headers.update(headers_extra)
    http.mockresponse(url, code=status, content=body, headers=headers)
    return headers


class TestReplicaIntegrityFetch:
    def test_challenge_is_fresh_per_request(self, integrity_rt):
        rt, xom, http, key, calls = integrity_rt
        url = "http://localhost/+changelog/0-"
        http.mockresponse(url, code=404)
        rt.fetch_multi(0)
        rt.fetch_multi(0)
        challenges = [
            call["extra_headers"].get(H_REPLICA_CHALLENGE)
            for call in http.call_log
            if call["url"] == url]
        assert len(challenges) == 2
        assert all(c and len(c) == 64 for c in challenges)
        assert challenges[0] != challenges[1]

    def test_full_signed_sync_commits_and_binds(
            self, integrity_rt, source_xom, fixed_challenge):
        rt, replica_xom, http, key, subscriber_calls = integrity_rt
        add_source_users(source_xom, "alice", "bob")
        latest = source_xom.keyfs.get_current_serial()
        records = raw_changelog_entries(source_xom, range(0, latest + 1))
        url = "http://localhost/+changelog/0-"
        mock_signed_reply(
            http, url, key, challenge=FIXED_CHALLENGE, start_serial=0,
            uuid=PRIMARY_UUID, records=records, head_serial=latest)

        result = rt.fetch_multi(0)
        assert result is True
        assert replica_xom.keyfs.get_current_serial() == latest
        assert replica_user_exists(replica_xom, "alice")
        assert replica_user_exists(replica_xom, "bob")
        assert subscriber_calls == list(range(0, latest + 1))
        # the bootstrap binding is persisted with the first commit
        assert replica_xom.config.get_primary_uuid() == PRIMARY_UUID
        assert rt.get_primary_serial() == latest

    def test_unsigned_legacy_response_rejected(
            self, integrity_rt, source_xom, caplog):
        rt, replica_xom, http, key, calls = integrity_rt
        add_source_users(source_xom, "legacy")
        latest = source_xom.keyfs.get_current_serial()
        records = raw_changelog_entries(source_xom, range(0, latest + 1))
        legacy_body = dumps([(serial, loads(raw)[0]) for serial, raw in records])
        http.mockresponse(
            "http://localhost/+changelog/0-",
            code=200, content=legacy_body,
            headers={H_PRIMARY_UUID: PRIMARY_UUID,
                     H_MASTER_UUID: PRIMARY_UUID,
                     "X-DEVPI-SERIAL": str(latest),
                     "Content-Type": "application/octet-stream"})
        result = rt.fetch_multi(0)
        assert result is False
        assert replica_xom.keyfs.get_current_serial() == -1
        assert replica_xom.config.get_primary_uuid() is None
        assert calls == []
        assert caplog.getrecords("rejecting replica changelog response")

    def test_tampered_record_keeps_committed_prefix_and_valid_header(
            self, integrity_rt, source_xom, fixed_challenge, caplog):
        rt, replica_xom, http, key, subscriber_calls = integrity_rt
        add_source_users(source_xom, "alice", "bob", "carol")
        latest = source_xom.keyfs.get_current_serial()
        records = raw_changelog_entries(source_xom, range(0, latest + 1))
        url = "http://localhost/+changelog/0-"
        # sign the round header for the full head serial, but corrupt
        # the last record's raw bytes after tagging
        good_body, signer = build_authenticated_body(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, records=records[:-1], marker=False)
        last_serial, last_raw = records[-1]
        bad_frames = io.BytesIO()
        bad_frames.write(good_body)
        bad_frames.write(dumps(last_serial))
        bad_frames.write(dumps(last_raw + b"x"))
        bad_frames.write(dumps(signer.record_tag(last_serial, last_raw)))
        bad_frames.write(dumps(REPLICA_INTEGRITY_END_MARKER))
        headers = signed_headers(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, status_code=200,
            devpi_serial=latest)
        headers["Content-Type"] = "application/octet-stream"
        http.mockresponse(url, code=200, content=bad_frames.getvalue(),
                          headers=headers)

        result = rt.fetch_multi(0)
        assert result is False
        # all but the last record form the committed continuous prefix
        assert replica_xom.keyfs.get_current_serial() == latest - 1
        assert replica_user_exists(replica_xom, "alice")
        assert replica_user_exists(replica_xom, "bob")
        assert not replica_user_exists(replica_xom, "carol")
        assert subscriber_calls == list(range(0, latest))
        # the authenticated response header remains valid for status
        assert rt.get_primary_serial() == latest
        assert replica_xom.config.get_primary_uuid() == PRIMARY_UUID
        assert caplog.getrecords("record authentication failed")

    def test_gap_stops_at_prefix(self, integrity_rt, source_xom, fixed_challenge):
        rt, replica_xom, http, key, calls = integrity_rt
        add_source_users(source_xom, "alice", "bob")
        records = raw_changelog_entries(source_xom, [0, 2])
        url = "http://localhost/+changelog/0-"
        mock_signed_reply(
            http, url, key, challenge=FIXED_CHALLENGE, start_serial=0,
            uuid=PRIMARY_UUID, records=records, head_serial=2)
        assert rt.fetch_multi(0) is False
        assert replica_xom.keyfs.get_current_serial() == 0
        assert calls == [0]

    def test_duplicate_serial_stops_at_prefix(
            self, integrity_rt, source_xom, fixed_challenge):
        rt, replica_xom, http, key, calls = integrity_rt
        add_source_users(source_xom, "alice")
        records = raw_changelog_entries(source_xom, [0, 1])
        records = records + [records[1]]
        url = "http://localhost/+changelog/0-"
        mock_signed_reply(
            http, url, key, challenge=FIXED_CHALLENGE, start_serial=0,
            uuid=PRIMARY_UUID, records=records, head_serial=2)
        assert rt.fetch_multi(0) is False
        assert replica_xom.keyfs.get_current_serial() == 1
        assert calls == [0, 1]

    def test_binding_uuid_mismatch_rejected_and_kept(
            self, integrity_rt, fixed_challenge):
        rt, replica_xom, http, key, calls = integrity_rt
        replica_xom.config.set_primary_uuid(BOUND_UUID)
        records = [(0, dumps(({"x/.config": {"x": 1}}, [])))]
        url = "http://localhost/+changelog/0-"
        mock_signed_reply(
            http, url, key, challenge=FIXED_CHALLENGE, start_serial=0,
            uuid=OTHER_UUID, records=records, head_serial=0)
        assert rt.fetch_multi(0) is False
        assert replica_xom.config.get_primary_uuid() == BOUND_UUID
        assert replica_xom.keyfs.get_current_serial() == -1
        assert calls == []

    def test_unsigned_response_keeps_existing_binding(
            self, integrity_rt, caplog):
        rt, replica_xom, http, key, calls = integrity_rt
        replica_xom.config.set_primary_uuid(BOUND_UUID)
        http.mockresponse(
            "http://localhost/+changelog/0-",
            code=200, content=dumps([(0, {})]),
            headers={H_PRIMARY_UUID: OTHER_UUID,
                     "X-DEVPI-SERIAL": "0"})
        assert rt.fetch_multi(0) is False
        assert replica_xom.config.get_primary_uuid() == BOUND_UUID
        assert caplog.getrecords("rejecting replica changelog response")

    def test_rejects_wrong_uuid_then_accepts_bound_primary(
            self, integrity_rt, source_xom, fixed_challenge):
        rt, replica_xom, http, key, calls = integrity_rt
        replica_xom.config.set_primary_uuid(BOUND_UUID)
        add_source_users(source_xom, "alice")
        latest = source_xom.keyfs.get_current_serial()
        records = raw_changelog_entries(source_xom, range(0, latest + 1))
        url = "http://localhost/+changelog/0-"
        # first round is authentic but for a different primary UUID
        mock_signed_reply(
            http, url, key, challenge=FIXED_CHALLENGE, start_serial=0,
            uuid=OTHER_UUID, records=records, head_serial=latest)
        assert rt.fetch_multi(0) is False
        assert replica_xom.config.get_primary_uuid() == BOUND_UUID
        assert replica_xom.keyfs.get_current_serial() == -1

        # the bound primary answers correctly on the next round
        mock_signed_reply(
            http, url, key, challenge=FIXED_CHALLENGE, start_serial=0,
            uuid=BOUND_UUID, records=records, head_serial=latest)
        assert rt.fetch_multi(0) is True
        assert replica_xom.config.get_primary_uuid() == BOUND_UUID
        assert replica_xom.keyfs.get_current_serial() == latest
        assert calls == list(range(0, latest + 1))
        assert replica_user_exists(replica_xom, "alice")

    def test_202_reports_progress_without_import(
            self, integrity_rt, fixed_challenge):
        rt, replica_xom, http, key, calls = integrity_rt
        url = "http://localhost/+changelog/0-"
        headers = signed_headers(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, status_code=202, devpi_serial=-1)
        headers["Content-Type"] = "application/octet-stream"
        http.mockresponse(url, code=202, content=b"", headers=headers)
        assert rt.fetch_multi(0) is True
        assert replica_xom.keyfs.get_current_serial() == -1
        assert calls == []
        assert rt.get_primary_serial() == -1

    def test_202_without_auth_rejected(self, integrity_rt, caplog):
        rt, replica_xom, http, key, calls = integrity_rt
        http.mockresponse(
            "http://localhost/+changelog/0-", code=202, content=b"",
            headers={H_PRIMARY_UUID: PRIMARY_UUID,
                     "X-DEVPI-SERIAL": "-1"})
        assert rt.fetch_multi(0) is False
        assert caplog.getrecords("rejecting replica changelog response")


class _FakeStreamResponse:
    """Minimal streaming response implementing the httpx surface used."""

    def __init__(self, body, content_type=REPLICA_CONTENT_TYPE, chunksize=4096):
        self._body = body
        self.headers = {"content-type": content_type}
        self.status_code = 200
        self._chunksize = chunksize
        self.closed = False

    def iter_bytes(self, chunk_size=65536):
        size = min(chunk_size, self._chunksize)
        for pos in range(0, len(self._body), size):
            yield self._body[pos:pos + size]

    def close(self):
        self.closed = True


class TestIntegrityStreamingHandler:
    def test_streaming_handler_imports_verified_records(
            self, integrity_rt, source_xom, fixed_challenge):
        rt, replica_xom, http, key, calls = integrity_rt
        add_source_users(source_xom, "alice", "bob")
        latest = source_xom.keyfs.get_current_serial()
        records = raw_changelog_entries(source_xom, range(0, latest + 1))
        body, _ = build_authenticated_body(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, records=records)
        response = _FakeStreamResponse(body)
        round_ = type(
            "_Round", (), {
                "key": key,
                "challenge": FIXED_CHALLENGE,
                "start_serial": 0,
                "primary_uuid": PRIMARY_UUID,
                "bootstrap_uuid": PRIMARY_UUID,
            })()
        rt.handler_integrity(response, round_)
        assert response.closed is True
        assert replica_xom.keyfs.get_current_serial() == latest
        assert calls == list(range(0, latest + 1))
        assert replica_xom.config.get_primary_uuid() == PRIMARY_UUID
        assert replica_user_exists(replica_xom, "alice")
        assert replica_user_exists(replica_xom, "bob")

    def test_streaming_handler_stops_on_bad_record(
            self, integrity_rt, source_xom, fixed_challenge):
        rt, replica_xom, http, key, calls = integrity_rt
        add_source_users(source_xom, "alice", "bob")
        latest = source_xom.keyfs.get_current_serial()
        records = raw_changelog_entries(source_xom, range(0, latest + 1))
        body, signer = build_authenticated_body(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, records=records)
        # drop the end marker to simulate a broken stream
        marker_frame = dumps(REPLICA_INTEGRITY_END_MARKER)
        assert body.endswith(marker_frame)
        body = body[: -len(marker_frame)]
        response = _FakeStreamResponse(body)
        round_ = type(
            "_Round", (), {
                "key": key,
                "challenge": FIXED_CHALLENGE,
                "start_serial": 0,
                "primary_uuid": PRIMARY_UUID,
                "bootstrap_uuid": None,
            })()
        with pytest.raises(ReplicaIntegrityError, match="end marker"):
            rt.handler_integrity(response, round_)
        # every complete record before the missing marker is committed
        assert replica_xom.keyfs.get_current_serial() == latest
        assert calls == list(range(0, latest + 1))


# ---------------------------------------------------------------------------
# restart persistence and /+status
# ---------------------------------------------------------------------------

class TestIntegrityStatusRestart:
    def test_fresh_replica_status_has_empty_primary_uuid(
            self, makexom, maketestapp, integrity_key, secretfile):
        key_path, key = integrity_key
        xom = makexom([
            "--primary-url", "http://localhost",
            "--secretfile", secretfile,
            "--replica-integrity-key", str(key_path),
        ])
        app = maketestapp(xom)
        data = app.get_json("/+status").json["result"]
        assert data["role"] == "REPLICA"
        assert data["primary-uuid"] is None
        assert data["master-uuid"] is None
        assert data["primary-serial"] is None

    def test_fresh_replica_restart_still_has_empty_primary_uuid(
            self, makexom, maketestapp, integrity_key, secretfile):
        key_path, _key = integrity_key
        serverdir = integrity_key[0].parent / "fresh-replica-data"
        opts = [
            "--serverdir", str(serverdir),
            "--primary-url", "http://localhost",
            "--secretfile", secretfile,
            "--replica-integrity-key", str(key_path),
        ]
        first = makexom(opts)
        assert first.keyfs.get_current_serial() == -1
        # restart with the same server directory, no commit ever happened
        restarted = makexom(opts)
        data = maketestapp(restarted).get_json("/+status").json["result"]
        assert data["primary-uuid"] is None
        assert data["master-uuid"] is None
        assert data["serial"] == -1
        assert data["primary-serial"] is None

    def test_commit_then_restart_shows_primary_uuid_and_resume_serial(
            self, makexom, maketestapp, integrity_key, secretfile,
            fixed_challenge, source_xom):
        key_path, key = integrity_key
        serverdir = integrity_key[0].parent / "replica-data"
        opts = [
            "--serverdir", str(serverdir),
            "--primary-url", "http://localhost",
            "--secretfile", secretfile,
            "--argon2-memory-cost", "8",
            "--argon2-parallelism", "1",
            "--argon2-time-cost", "1",
            "--replica-integrity-key", str(key_path),
        ]
        xom = makexom(opts)
        rt = xom.replica_thread
        rt.log = threadlog
        rt.initial_fetch = False
        # simulate one committed change belonging to PRIMARY_UUID
        rt.xom.config.set_primary_uuid(PRIMARY_UUID)
        records = raw_changelog_entries(source_xom, [0])
        body, _ = build_authenticated_body(
            key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID, records=records)
        round_ = type(
            "_Round", (), {
                "key": key,
                "challenge": FIXED_CHALLENGE,
                "start_serial": 0,
                "primary_uuid": PRIMARY_UUID,
                "bootstrap_uuid": None,
            })()
        stream = io.BytesIO(body)
        records_iter = iter_verified_changelog_records(
            stream, key, challenge=FIXED_CHALLENGE, start_serial=0,
            primary_uuid=PRIMARY_UUID)
        rt._import_verified_records(records_iter, round_)
        assert xom.keyfs.get_current_serial() == 0
        assert json.loads((serverdir / ".nodeinfo").read_text())[
            "primary-uuid"] == PRIMARY_UUID

        # restart: new process/xom on the same server directory
        xom2 = makexom(opts)
        app2 = maketestapp(xom2)
        data = app2.get_json("/+status").json["result"]
        assert data["primary-uuid"] == PRIMARY_UUID
        assert data["master-uuid"] == PRIMARY_UUID
        # the next request starts at the last committed serial + 1
        assert xom2.keyfs.get_current_serial() == 0
        assert xom2.keyfs.get_next_serial() == 1


# ---------------------------------------------------------------------------
# real subprocess end-to-end through the actual CLI
# ---------------------------------------------------------------------------

def _free_port(host="127.0.0.1"):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        s.listen(1)
        return s.getsockname()[1]


def _wait_for_port(port, timeout=60):
    import requests
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            requests.get(f"http://127.0.0.1:{port}/+status", timeout=2)
            return
        except Exception:  # noqa: BLE001
            time.sleep(0.5)
    raise RuntimeError(f"server on port {port} did not become ready")


JSON_HEADERS = {"Accept": "application/json"}


def _status_json(url):
    import requests
    return requests.get(url + "/+status", headers=JSON_HEADERS, timeout=10).json()[
        "result"]


def _start_server(args, log_path):
    log_f = open(log_path, "wb")  # noqa: SIM115
    proc = subprocess.Popen(  # noqa: S603
        _devpi_server_command(args),
        stdout=log_f, stderr=subprocess.STDOUT)
    return proc, log_f


def _devpi_server_command(args):
    executable = shutil.which("devpi-server")
    if executable:
        return [executable, *args]
    return [sys.executable, "-m", "devpi_server", *args]


def _run_devpi_init(args):
    executable = shutil.which("devpi-init")
    if executable:
        subprocess.check_call([executable, *args])  # noqa: S603
        return
    code = (
        "import sys; "
        "from devpi_server.init import init; "
        "sys.exit(init(argv=['devpi-init', *sys.argv[1:]]))"
    )
    subprocess.check_call(  # noqa: S603
        [sys.executable, "-c", code, *args])


@pytest.mark.slow
@pytest.mark.parametrize("streaming", [True, False], ids=["streaming", "requests"])
def test_subprocess_replication_with_integrity_key(
        tmp_path, streaming):
    import requests

    key_path = tmp_path / "integrity-32.key"
    key_path.write_bytes(secrets.token_bytes(32))
    key_path.chmod(0o600)
    secret_path = make_replica_secret_file(tmp_path)
    primary_dir = tmp_path / "primary"
    replica_dir = tmp_path / f"replica-{'stream' if streaming else 'req'}"
    primary_port = _free_port()
    replica_port = _free_port()
    base_args = [
        "--secretfile", secret_path,
        "--argon2-memory-cost", "8",
        "--argon2-parallelism", "1",
        "--argon2-time-cost", "1",
        "--replica-integrity-key", str(key_path),
    ]
    _run_devpi_init(["--serverdir", str(primary_dir)])
    primary_proc, primary_log = _start_server([
        "--role", "primary",
        "--host", "127.0.0.1", "--port", str(primary_port),
        "--requests-only",
        "--serverdir", str(primary_dir),
        *base_args,
    ], tmp_path / "primary.log")
    replica_proc = None
    replica_log = None
    try:
        _wait_for_port(primary_port)
        primary_url = f"http://127.0.0.1:{primary_port}"
        primary_status = _status_json(primary_url)
        primary_uuid = primary_status["uuid"]

        _run_devpi_init([
            "--serverdir", str(replica_dir),
            "--role", "replica",
            "--primary-url", primary_url])
        replica_args = [
            "--host", "127.0.0.1", "--port", str(replica_port),
            "--serverdir", str(replica_dir),
            *base_args,
        ]
        if not streaming:
            replica_args.append("--no-replica-streaming")
        replica_proc, replica_log = _start_server(
            replica_args, tmp_path / "replica.log")
        _wait_for_port(replica_port)
        replica_url = f"http://127.0.0.1:{replica_port}"

        # wait for the initial sync of the init-created root data
        deadline = time.time() + 45
        while time.time() < deadline:
            status = _status_json(replica_url)
            if status["serial"] >= primary_status["serial"]:
                break
            time.sleep(0.5)
        replica_status = _status_json(replica_url)
        assert replica_status["primary-uuid"] == primary_uuid
        assert replica_status["serial"] >= primary_status["serial"]
        assert replica_status["primary-serial"] == primary_status["serial"]

        # create a new user on the primary and wait for replication
        session = requests.Session()
        session.headers.update(JSON_HEADERS)
        login = session.post(
            primary_url + "/+login",
            json={"user": "root", "password": ""}, timeout=10).json()
        auth = base64.b64encode(
            f"root:{login['result']['password']}".encode()).decode()
        headers = {"X-Devpi-Auth": auth,
                   "Content-Type": "application/json"}
        r = session.put(
            primary_url + "/newuser",
            headers=headers, json={"password": "secret123"}, timeout=10)
        assert r.status_code in (200, 201), r.text
        deadline = time.time() + 45
        while time.time() < deadline:
            status = _status_json(replica_url)
            if status["serial"] > replica_status["serial"]:
                break
            time.sleep(0.5)
        user_on_replica = requests.get(
            replica_url + "/newuser",
            headers=JSON_HEADERS, timeout=10)
        assert user_on_replica.status_code == 200
        body = user_on_replica.json()
        assert body["result"]["username"] == "newuser"

        # the nodeinfo binding survived and the status header serial
        # is authenticated end to end
        nodeinfo = json.loads((replica_dir / ".nodeinfo").read_text())
        assert nodeinfo["primary-uuid"] == primary_uuid
    finally:
        if replica_proc is not None:
            replica_proc.terminate()
            try:
                replica_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                replica_proc.kill()
        if primary_proc is not None:
            primary_proc.terminate()
            try:
                primary_proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                primary_proc.kill()
        for log_f in (primary_log, replica_log):
            if log_f is not None:
                log_f.close()
