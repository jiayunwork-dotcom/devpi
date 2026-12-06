"""Tests for the immutable ``release_review`` index option and the
``/{user}/{index}/{project}/{version}/+review`` workflow.

The tests use the repository's ``mapp``/``testapp`` fixtures and the
``Mapp.upload_file_pypi`` / ``Mapp.push`` helpers.  The module is marked
``notransaction`` like ``test_views.py`` so every HTTP request runs in
its own committed keyfs transaction, which is also required for the
restart and concurrency checks.
"""

from .plugin import Mapp
from devpi_server.filestore import make_splitdir
from webtest.forms import Upload
import hashlib
import json
import pytest
import threading


pytestmark = [pytest.mark.notransaction]


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def review_url(stage, project="pkg", version="1.0"):
    return f"/{stage}/{project}/{version}/+review"


def file_path(stage, basename, content):
    """Direct ``+f`` path of a file stored with the default sha256 layout."""
    digest = sha256_hex(content)
    hashdir_a, hashdir_b = make_splitdir(f"sha256={digest}")
    return f"/{stage}/+f/{hashdir_a}/{hashdir_b}/{basename}"


def get_review(testapp, stage, *, project="pkg", version="1.0", code=200):
    r = testapp.get_json(review_url(stage, project, version), expect_errors=True)
    assert r.status_code == code, r.text
    return r


def post_review(testapp, stage, revision, *, code=204, project="pkg", version="1.0"):
    r = testapp.post_json(
        review_url(stage, project, version), {"revision": revision}, expect_errors=True
    )
    assert r.status_code == code, r.text
    return r


class TestReleaseReviewConfig:
    def test_flag_defaults_off_and_is_immutable(self, mapp, testapp):
        mapp.login_root()
        mapp.create_and_login_user("cfgowner", "pw")
        # indexes without the option keep the old behaviour and expose
        # the normalized default
        mapp.create_index("plain")
        plain = mapp.getjson("/cfgowner/plain")["result"]
        assert plain["release_review"] is False

        mapp.create_index("review", indexconfig={"release_review": True})
        stage = "cfgowner/review"
        result = mapp.getjson(f"/{stage}")["result"]
        assert result["type"] == "stage"
        assert result["release_review"] is True

        # a full config round-trip (as the web UI / helper do) keeps it
        result["description"] = "round trip"
        mapp.modify_index(stage, result, code=200)
        assert mapp.getjson(f"/{stage}")["result"]["release_review"] is True

        # the switch can not be turned off via JSON PATCH
        r = testapp.patch_json(
            f"/{stage}", {"release_review": False}, expect_errors=True
        )
        assert r.status_code == 400
        assert "release_review" in r.json["message"]

        # nor via the list-action PATCH syntax
        r = testapp.patch_json(
            f"/{stage}", ["release_review=False"], expect_errors=True
        )
        assert r.status_code == 400

        # and it can not be turned on for an existing plain index
        r = testapp.patch_json(
            "/cfgowner/plain", {"release_review": True}, expect_errors=True
        )
        assert r.status_code == 400
        assert mapp.getjson("/cfgowner/plain")["result"]["release_review"] is False

    def test_flag_accepts_boolean_string(self, mapp):
        mapp.create_and_login_user("cfgowner2", "pw")
        mapp.create_index("review2", indexconfig={"release_review": "true"})
        assert mapp.getjson("/cfgowner2/review2")["result"]["release_review"] is True


class TestReleaseReviewWorkflow:
    def test_manifest_approval_and_visibility(self, mapp, testapp):
        mapp.create_and_login_user("owner1", "pw")
        api = mapp.create_index("review", indexconfig={"release_review": True})
        stage = api.stagename

        # no pending batch yet -> 404 for the owner
        get_review(testapp, stage, code=404)

        # non-owners (and anonymous) are forbidden on the review address
        mapp.create_user("intruder", "pw2")
        mapp.login("intruder", "pw2")
        r = testapp.get_json(review_url(stage), expect_errors=True)
        assert r.status_code == 403
        r = testapp.post_json(review_url(stage), {"revision": "x"}, expect_errors=True)
        assert r.status_code == 403
        testapp.auth = None
        r = testapp.get_json(review_url(stage), expect_errors=True)
        assert r.status_code == 403
        mapp.login("owner1", "pw")

        content_a = b"platform-a-bytes"
        name_a = "pkg-1.0.tar.gz"
        mapp.upload_file_pypi(name_a, content_a, "pkg", "1.0")

        review = get_review(testapp, stage).json
        assert isinstance(review["revision"], str)
        assert review["revision"]
        rev1 = review["revision"]
        assert review["files"] == {name_a: sha256_hex(content_a)}
        assert review["files"][name_a] == sha256_hex(content_a).lower()

        # metadata-only registration does not create a revision
        mapp.set_versiondata(dict(name="pkg", version="1.0", summary="metadata only"))
        assert get_review(testapp, stage).json["revision"] == rev1

        content_b = b"platform-b-bytes-xx"
        name_b = "pkg-1.0-py3-none-any.whl"
        mapp.upload_file_pypi(name_b, content_b, "pkg", "1.0")

        review = get_review(testapp, stage).json
        rev2 = review["revision"]
        assert rev2 != rev1
        assert review["files"] == {
            name_a: sha256_hex(content_a),
            name_b: sha256_hex(content_b),
        }

        # invalid approval payloads
        for payload in (
            {},
            {"revision": ""},
            {"revision": 123},
            {"revision": None},
            {"revision": ["a"]},
        ):
            r = testapp.post_json(review_url(stage), payload, expect_errors=True)
            assert r.status_code == 400, (payload, r.status_code, r.text)
        r = testapp.post(
            review_url(stage),
            "not json",
            headers={"Content-Type": "application/json"},
            expect_errors=True,
        )
        assert r.status_code == 400

        # a stale revision is rejected and the current batch stays
        post_review(testapp, stage, rev1, code=409)
        assert get_review(testapp, stage).json["revision"] == rev2

        # approving the current revision returns 204 and clears the batch
        r = post_review(testapp, stage, rev2, code=204)
        assert r.body == b""
        get_review(testapp, stage, code=404)
        # approving again without a pending batch conflicts
        post_review(testapp, stage, rev2, code=409)

        # +simple HTML only lists the released files
        simple = mapp.get_simple("pkg")
        assert simple.status_code == 200
        assert name_a in simple.text
        assert name_b in simple.text
        paths = mapp.get_release_paths("pkg")
        assert sorted(p.rsplit("/", 1)[-1].split("#", 1)[0] for p in paths) == sorted(
            [name_a, name_b]
        )

        # PEP 503 JSON simple index agrees
        r = testapp.get(
            f"/{stage}/+simple/pkg/",
            headers={"Accept": "application/vnd.pypi.simple.v1+json"},
        )
        assert r.status_code == 200
        json_names = sorted(f["filename"] for f in r.json["files"])
        assert json_names == sorted([name_a, name_b])

        # project/version JSON only expose the released links
        proj = mapp.getjson(f"/{stage}/pkg")["result"]
        link_names = sorted(
            link["href"].rsplit("/", 1)[-1].split("#", 1)[0]
            for link in proj["1.0"]["+links"]
            if link["rel"] == "releasefile"
        )
        assert link_names == sorted([name_a, name_b])
        ver = mapp.getjson(f"/{stage}/pkg/1.0")["result"]
        assert len([l for l in ver["+links"] if l["rel"] == "releasefile"]) == 2

        # the released bytes are downloadable at their original links
        for name, content in ((name_a, content_a), (name_b, content_b)):
            path = file_path(stage, name, content)
            r = testapp.get(path)
            assert r.status_code == 200
            assert r.body == content
            r = testapp._gen_request("HEAD", path, expect_errors=True)
            assert r.status_code == 200
            assert r.headers["content-length"] == str(len(content))

    def test_pending_files_are_hidden_and_do_not_shadow_bases(self, mapp, testapp):
        mapp.create_and_login_user("inh", "pw")
        # a normal base index with the same filename
        mapp.create_index("base")
        base_content = b"inherited-base-bytes"
        base_name = "pkg-1.0.tar.gz"
        mapp.upload_file_pypi(base_name, base_content, "pkg", "1.0")
        base_path = file_path("inh/base", base_name, base_content)
        assert testapp.get(base_path).body == base_content

        # the review index inherits the base
        api = mapp.create_index(
            "rev", indexconfig={"release_review": True, "bases": ["inh/base"]}
        )
        stage = api.stagename
        pending_content = b"pending-review-bytes"
        mapp.upload_file_pypi(
            base_name, pending_content, "pkg", "1.0", set_whitelist=False
        )

        pending_path = file_path(stage, base_name, pending_content)
        # the pending-only direct link is 404 for GET and HEAD
        assert testapp.get(pending_path).status_code == 404
        r = testapp._gen_request("HEAD", pending_path, expect_errors=True)
        assert r.status_code == 404

        # the simple page must show the inherited base file, not the
        # pending review link with the same name
        paths = mapp.get_release_paths("pkg")
        assert len(paths) == 1
        assert paths[0].startswith("/inh/base/+f/")
        assert testapp.get(paths[0]).body == base_content

        # the owner review manifest records the pending bytes hash
        review = get_review(testapp, stage).json
        assert review["files"][base_name] == sha256_hex(pending_content)

        # after approval the review file shadows the inherited same name
        post_review(testapp, stage, review["revision"], code=204)
        paths = mapp.get_release_paths("pkg")
        assert len(paths) == 1
        assert paths[0].startswith(f"/{stage}/+f/")
        assert testapp.get(paths[0]).body == pending_content
        # the inherited base link is still directly downloadable
        assert testapp.get(base_path).body == base_content

    def test_replacement_keeps_last_released_until_next_approval(self, mapp, testapp):
        mapp.create_and_login_user("repl", "pw")
        api = mapp.create_index("review", indexconfig={"release_review": True})
        stage = api.stagename
        name = "pkg-1.0.tar.gz"
        content_v1 = b"version-one-bytes"
        content_v2 = b"version-two-different-bytes"

        mapp.upload_file_pypi(name, content_v1, "pkg", "1.0")
        rev1 = get_review(testapp, stage).json["revision"]
        path_v1 = file_path(stage, name, content_v1)
        post_review(testapp, stage, rev1, code=204)
        assert testapp.get(path_v1).body == content_v1

        # uploading replacement bytes starts a new batch based on the
        # released set; the old link must keep serving until approval
        mapp.upload_file_pypi(name, content_v2, "pkg", "1.0")
        review = get_review(testapp, stage).json
        rev2 = review["revision"]
        assert rev2 != rev1
        assert review["files"][name] == sha256_hex(content_v2)
        path_v2 = file_path(stage, name, content_v2)

        assert testapp.get(path_v1).status_code == 200
        assert testapp.get(path_v1).body == content_v1
        assert testapp.get(path_v2).status_code == 404

        # approving the replacement switches the released set
        post_review(testapp, stage, rev2, code=204)
        assert testapp.get(path_v2).status_code == 200
        assert testapp.get(path_v2).body == content_v2
        # the replaced-out old file is no longer reachable
        assert testapp.get(path_v1).status_code == 404
        r = testapp._gen_request("HEAD", path_v1, expect_errors=True)
        assert r.status_code == 404


class TestReleaseReviewPushAndDelete:
    def test_internal_push_uses_released_set_and_blocks_review_target(
        self, mapp, testapp
    ):
        mapp.create_and_login_user("pushowner", "pw")
        mapp.create_index("dest")
        dest_stage = "pushowner/dest"
        api = mapp.create_index("rev", indexconfig={"release_review": True})
        src_stage = api.stagename
        name = "pkg-1.0.tar.gz"
        content = b"push-me-after-approval"

        mapp.upload_file_pypi(name, content, "pkg", "1.0")

        # no released files yet: in-site push -> 409, target unchanged
        r = mapp.push("pkg", "1.0", dest_stage, indexname=src_stage, code=409)
        assert "released files" in r.json["message"]
        dest_index = mapp.getjson(f"/{dest_stage}")["result"]
        assert dest_index["projects"] == []
        r = testapp.get_json(f"/{dest_stage}/pkg", expect_errors=True)
        assert r.status_code == 404

        # external push from a review source is refused
        r = testapp.push(
            f"/{src_stage}",
            json.dumps(
                {
                    "name": "pkg",
                    "version": "1.0",
                    "posturl": "http://example.invalid/upload/",
                    "username": "u",
                    "password": "p",
                }
            ),
            expect_errors=True,
        )
        assert r.status_code == 409
        assert "external" in r.json["message"]

        # approve the pending batch, then the internal push works and
        # only the released file set is transferred
        rev = get_review(testapp, src_stage).json["revision"]
        post_review(testapp, src_stage, rev, code=204)
        mapp.push("pkg", "1.0", dest_stage, indexname=src_stage, code=200)

        dest_links = mapp.getreleaseslist("pkg", indexname=dest_stage)
        assert len(dest_links) == 1
        dest_path = dest_links[0]
        assert mapp.downloadrelease(200, dest_path) == content

        # pushing into a review-enabled target is always 409 and the
        # target keeps its released content
        r = mapp.push("pkg", "1.0", src_stage, indexname=dest_stage, code=409)
        assert "release-review" in r.json["message"]
        src_ver = mapp.getjson(f"/{src_stage}/pkg/1.0")["result"]
        release_links = [l for l in src_ver["+links"] if l["rel"] == "releasefile"]
        assert len(release_links) == 1
        assert testapp.get(file_path(src_stage, name, content)).body == content

    def test_f_delete_blocked_but_version_delete_clears_review(self, mapp, testapp):
        mapp.create_and_login_user("delowner", "pw")
        api = mapp.create_index("review", indexconfig={"release_review": True})
        stage = api.stagename
        name = "pkg-1.0.tar.gz"
        content = b"delete-me"
        mapp.upload_file_pypi(name, content, "pkg", "1.0")
        rev_old = get_review(testapp, stage).json["revision"]
        path = file_path(stage, name, content)
        post_review(testapp, stage, rev_old, code=204)
        assert testapp.get(path).status_code == 200

        # individual +f DELETE is rejected with 409
        testapp.xdel(409, path)
        assert testapp.get(path).status_code == 200

        # a pending-only direct link DELETE is rejected too
        pending_name = "pkg-1.0-wheel.whl"
        pending_content = b"pending-delete-me"
        mapp.upload_file_pypi(
            pending_name, pending_content, "pkg", "1.0", set_whitelist=False
        )
        pending_path = file_path(stage, pending_name, pending_content)
        testapp.xdel(409, pending_path)

        # deleting the whole version clears pending and released state;
        # the removed file entries report the repo's "deleted in later
        # serial" status (410) at their old links
        r = testapp.delete_json(f"/{stage}/pkg/1.0", {}, expect_errors=True)
        assert r.status_code == 200, r.text
        get_review(testapp, stage, code=404)
        assert testapp.get(path).status_code == 410
        assert testapp.get(pending_path).status_code == 410

        # re-upload works, but the old revision can never be approved again
        mapp.upload_file_pypi(name, content, "pkg", "1.0")
        rev_new = get_review(testapp, stage).json["revision"]
        assert rev_new != rev_old
        post_review(testapp, stage, rev_old, code=409)
        post_review(testapp, stage, rev_new, code=204)
        assert testapp.get(path).body == content

    def test_project_delete_clears_review_state(self, mapp, testapp):
        mapp.create_and_login_user("projdel", "pw")
        api = mapp.create_index("review", indexconfig={"release_review": True})
        stage = api.stagename
        name = "pkg-1.0.tar.gz"
        content = b"project-delete-bytes"
        mapp.upload_file_pypi(name, content, "pkg", "1.0")
        rev = get_review(testapp, stage).json["revision"]
        post_review(testapp, stage, rev, code=204)
        path = file_path(stage, name, content)
        assert testapp.get(path).status_code == 200

        mapp.delete_project("pkg", indexname=stage, code=200)
        get_review(testapp, stage, code=404)
        r = testapp.get_json(f"/{stage}/pkg", expect_errors=True)
        assert r.status_code == 404
        assert testapp.get(path).status_code == 410

        # the index itself still exists and works
        assert mapp.getjson(f"/{stage}")["result"]["projects"] == []


class TestReleaseReviewPersistence:
    def test_pending_and_released_state_survives_restart(
        self, mapp, makexom, maketestapp
    ):
        serverdir = mapp.xom.config.server_path
        mapp.create_and_login_user("restart", "pw123")
        api = mapp.create_index("rv", indexconfig={"release_review": True})
        stage = api.stagename
        name = "pkg-1.0.tar.gz"
        content_v1 = b"persisted-v1"
        content_v2 = b"persisted-v2-bytes"

        mapp.upload_file_pypi(name, content_v1, "pkg", "1.0")
        rev1 = get_review(mapp.testapp, stage).json["revision"]

        # restart the server process-equivalent: a fresh XOM/app on the
        # same server directory
        xom2 = makexom(["--serverdir", str(serverdir)])
        app2 = maketestapp(xom2)
        m2 = Mapp(app2)
        m2.xom = xom2
        m2.login("restart", "pw123")
        m2.use(stage)

        review_doc = app2.get_json(review_url(stage)).json
        assert review_doc["revision"] == rev1
        assert review_doc["files"] == {name: sha256_hex(content_v1)}

        # approval after restart needs no re-upload
        post_review(app2, stage, rev1, code=204)
        get_review(app2, stage, code=404)
        path_v1 = file_path(stage, name, content_v1)
        assert app2.get(path_v1).body == content_v1

        # replacement upload, then another restart while pending
        m2.upload_file_pypi(
            name, content_v2, "pkg", "1.0", register=False, set_whitelist=False
        )
        rev2 = app2.get_json(review_url(stage)).json["revision"]
        assert rev2 != rev1

        xom3 = makexom(["--serverdir", str(serverdir)])
        app3 = maketestapp(xom3)
        m3 = Mapp(app3)
        m3.xom = xom3
        m3.login("restart", "pw123")
        m3.use(stage)

        doc = app3.get_json(review_url(stage)).json
        assert doc["revision"] == rev2
        assert doc["files"][name] == sha256_hex(content_v2)
        path_v2 = file_path(stage, name, content_v2)
        assert app3.get(path_v1).status_code == 200
        assert app3.get(path_v2).status_code == 404

        post_review(app3, stage, rev2, code=204)
        assert app3.get(path_v2).status_code == 200
        assert app3.get(path_v2).body == content_v2
        assert app3.get(path_v1).status_code == 404


class TestReleaseReviewConcurrency:
    def test_upload_and_approve_serialize(self, mapp, maketestapp):
        mapp.create_and_login_user("conc", "pw")
        api = mapp.create_index("rv", indexconfig={"release_review": True})
        stage = api.stagename
        base_name = "pkg-1.0-base.tar.gz"
        base_content = b"base-snapshot"
        race_name = "pkg-1.0-race.tar.gz"
        race_content = b"uploaded-while-reviewing"

        mapp.upload_file_pypi(base_name, base_content, "pkg", "1.0")
        rev_base = get_review(mapp.testapp, stage).json["revision"]
        proxy_pw = mapp.auth[1]

        barrier = threading.Barrier(2)
        outcomes = {}
        errors = []

        def approve_worker():
            try:
                app = maketestapp(mapp.xom)
                app.set_auth("conc", proxy_pw)
                barrier.wait(timeout=30)
                r = app.post_json(
                    review_url(stage), {"revision": rev_base}, expect_errors=True
                )
                outcomes["approve"] = r.status_code
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        def upload_worker():
            try:
                app = maketestapp(mapp.xom)
                app.set_auth("conc", proxy_pw)
                barrier.wait(timeout=30)
                r = app.post(
                    f"/{stage}/",
                    {
                        ":action": "file_upload",
                        "name": "pkg",
                        "version": "1.0",
                        "content": Upload(race_name, race_content),
                    },
                    expect_errors=True,
                )
                outcomes["upload"] = r.status_code
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        t1 = threading.Thread(target=approve_worker)
        t2 = threading.Thread(target=upload_worker)
        t1.start()
        t2.start()
        t1.join(timeout=60)
        t2.join(timeout=60)
        assert not errors, errors
        assert outcomes["upload"] == 200
        # the approval either won the race (204, releasing exactly the
        # reviewed base snapshot) or lost it (409, because the upload
        # minted a newer revision)
        assert outcomes["approve"] in (204, 409)

        # in every serial ordering the concurrent upload is not lost and
        # its bytes are never part of the revision that was approved
        doc = get_review(mapp.testapp, stage).json
        assert doc["revision"] != rev_base
        assert doc["files"][base_name] == sha256_hex(base_content)
        assert doc["files"][race_name] == sha256_hex(race_content)

        ver = mapp.getjson(f"/{stage}/pkg/1.0")["result"]
        released_names = [
            l["href"].rsplit("/", 1)[-1].split("#", 1)[0]
            for l in ver.get("+links", [])
            if l["rel"] == "releasefile"
        ]
        assert race_name not in released_names
        assert (
            mapp.testapp.get(file_path(stage, race_name, race_content)).status_code
            == 404
        )

        if outcomes["approve"] == 204:
            # approval of rev_base released exactly the base snapshot
            assert released_names == [base_name]
            assert (
                mapp.testapp.get(file_path(stage, base_name, base_content)).body
                == base_content
            )
        else:
            # upload committed first: rev_base was stale, nothing new
            # was released by the failed approval
            assert released_names == []
            assert (
                mapp.testapp.get(file_path(stage, base_name, base_content)).status_code
                == 404
            )

    def test_approve_then_upload_is_a_valid_serial_order(self, mapp, testapp):
        # Serialization order "approval commits first, upload afterwards":
        # the approval releases exactly the reviewed snapshot; the later
        # upload starts a fresh batch seeded from the released set and
        # must not be released by the approval.
        mapp.create_and_login_user("serial", "pw")
        api = mapp.create_index("rv", indexconfig={"release_review": True})
        stage = api.stagename
        base_a = "pkg-1.0-a.tar.gz"
        base_b = "pkg-1.0-b.whl"
        content_a = b"base-a"
        content_b = b"base-b"
        mapp.upload_file_pypi(base_a, content_a, "pkg", "1.0")
        mapp.upload_file_pypi(base_b, content_b, "pkg", "1.0")
        rev = get_review(testapp, stage).json["revision"]
        post_review(testapp, stage, rev, code=204)

        later_name = "pkg-1.0-later.tar.gz"
        later_content = b"uploaded-after-approval"
        mapp.upload_file_pypi(later_name, later_content, "pkg", "1.0")

        review = get_review(testapp, stage).json
        assert review["revision"] != rev
        # the fresh batch continues from the released set (both base
        # files are retained) plus the new upload
        assert review["files"] == {
            base_a: sha256_hex(content_a),
            base_b: sha256_hex(content_b),
            later_name: sha256_hex(later_content),
        }
        ver = mapp.getjson(f"/{stage}/pkg/1.0")["result"]
        released = sorted(
            l["href"].rsplit("/", 1)[-1].split("#", 1)[0]
            for l in ver.get("+links", [])
            if l["rel"] == "releasefile"
        )
        assert released == sorted([base_a, base_b])
        assert (
            testapp.get(file_path(stage, later_name, later_content)).status_code == 404
        )
        assert testapp.get(file_path(stage, base_a, content_a)).body == content_a
        assert testapp.get(file_path(stage, base_b, content_b)).body == content_b

    def test_many_concurrent_uploads_all_kept(self, mapp, maketestapp):
        mapp.create_and_login_user("many", "pw")
        api = mapp.create_index("rv", indexconfig={"release_review": True})
        stage = api.stagename
        mapp.set_versiondata(dict(name="pkg", version="1.0"), set_whitelist=False)
        proxy_pw = mapp.auth[1]
        count = 8
        barrier = threading.Barrier(count)
        results = []
        errors = []

        def uploader(i):
            name = f"pkg-1.0-m{i:02d}.tar.gz"
            content = f"content-{i}".encode()
            try:
                app = maketestapp(mapp.xom)
                app.set_auth("many", proxy_pw)
                barrier.wait(timeout=30)
                r = app.post(
                    f"/{stage}/",
                    {
                        ":action": "file_upload",
                        "name": "pkg",
                        "version": "1.0",
                        "content": Upload(name, content),
                    },
                    expect_errors=True,
                )
                results.append((i, r.status_code, name, content))
            except Exception as e:  # noqa: BLE001
                errors.append(e)

        threads = [threading.Thread(target=uploader, args=(i,)) for i in range(count)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        assert not errors, errors
        assert len(results) == count
        assert all(code == 200 for _, code, _, _ in results), results

        doc = get_review(mapp.testapp, stage).json
        assert len(doc["files"]) == count
        for _, _, name, content in results:
            assert doc["files"][name] == sha256_hex(content)
