Add the immutable ``release_review`` index option for private stage indexes.
When enabled at creation via ``PUT /{user}/{index}`` with
``"release_review": true``, successful ``file_upload`` calls accumulate a
pending per-project/version review revision (filename to SHA-256 map)
which the index owner inspects with
``GET /{user}/{index}/{project}/{version}/+review`` and promotes with
``POST {"revision": ...}`` (204).  Installers, ``+simple``, project/version
JSON, ``+f`` GET/HEAD and in-site pushes only see the last approved file
set; pending and replaced files are 404 at direct links.  Pushes into or
out of a review-enabled index and individual ``+f`` deletes are rejected
with 409; whole-version deletion clears both review state and files.
Review state persists across restarts and upload/approval are serialized.
