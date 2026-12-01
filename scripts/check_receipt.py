"""Verify one reviewed receipt using only pull-request metadata and Git tree objects."""

import base64
import hashlib
import json
import os
import re
from urllib.request import Request, urlopen


CONTROL_REPOSITORY_ID = 1479208551
OWNER_ID = 260612491
DIGEST_FIELDS = {
    "baseline_sha256", "candidate_sha256", "runtime_sha256", "bundle_sha256", "approval_sha256"
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_receipt(raw, digest):
    require(len(raw) <= 1024, "Receipt exceeds the size limit")
    receipt = json.loads(raw)
    require(type(receipt) is dict and set(receipt) == {"schema"} | DIGEST_FIELDS, "Unknown or missing receipt fields")
    require(type(receipt["schema"]) is int and receipt["schema"] == 1, "Unsupported schema")
    for field in DIGEST_FIELDS:
        value = receipt[field]
        require(type(value) is str and re.fullmatch(r"[a-f0-9]{64}", value), "Expected a SHA-256 digest")
    require(len({receipt[key] for key in DIGEST_FIELDS}) == len(DIGEST_FIELDS), "Digest roles must be distinct")
    canonical = (json.dumps(receipt, sort_keys=True, separators=(",", ":")) + "\n").encode()
    require(raw == canonical, "Receipt must use canonical JSON")
    require(hashlib.sha256(raw).hexdigest() == digest, "Receipt differs from its filename digest")


def verify_pull(get, number, head):
    require(re.fullmatch(r"[1-9][0-9]*", number), "Invalid pull request number")
    require(re.fullmatch(r"[0-9a-f]{40}", head), "Invalid Git commit ID")
    pull_path = f"/pulls/{number}"
    pull = get(pull_path)
    require(pull["state"] == "open" and pull["base"]["ref"] == "main", "Unexpected pull request target")
    require(pull["user"]["id"] == OWNER_ID, "A release receipt must be proposed by the owner")
    require(pull["head"]["repo"]["id"] == pull["base"]["repo"]["id"] == CONTROL_REPOSITORY_ID, "Both branches must belong to the control repository")
    require(pull["head"]["sha"] == head and pull["changed_files"] == 1, "Expected one change on the requested revision")
    changes = get(pull_path + "/files?per_page=2")
    require(len(changes) == 1, "Expected exactly one new receipt")
    change = changes[0]
    path = re.fullmatch(r"receipts/([0-9a-f]{64})\.json", change["filename"])
    require(path and change["status"] == "added" and "previous_filename" not in change, "A release may only add one content-addressed receipt")
    digest = path.group(1)

    tree_hash = get(f"/git/commits/{head}")["tree"]["sha"]
    for name, mode, kind in (("receipts", "040000", "tree"), (digest + ".json", "100644", "blob")):
        tree = get(f"/git/trees/{tree_hash}")
        require(tree.get("truncated") is False, "Incomplete tree")
        entries = [item for item in tree["tree"] if item["path"] == name]
        require(len(entries) == 1 and entries[0]["mode"] == mode and entries[0]["type"] == kind, "Expected a directory and an ordinary file")
        tree_hash = entries[0]["sha"]
    require(tree_hash == change["sha"], "Pull request change does not match the Git tree")
    blob = get(f"/git/blobs/{tree_hash}")
    require(blob.get("sha") == tree_hash and blob["encoding"] == "base64" and 0 < blob["size"] <= 1024, "Invalid blob")
    raw = base64.b64decode(blob["content"].replace("\n", ""), validate=True)
    require(len(raw) == blob["size"], "Incomplete blob")
    verify_receipt(raw, digest)


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    require(re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo), "Invalid repository")
    def get(path):
        request = Request(f"https://api.github.com/repos/{repo}{path}", headers={
            "Authorization": "Bearer " + os.environ["GH_TOKEN"],
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        with urlopen(request, timeout=15) as result:
            data = result.read(2_000_001)
        require(len(data) <= 2_000_000, "GitHub response exceeds the size limit")
        return json.loads(data)

    verify_pull(get, os.environ["PR_NUMBER"], os.environ["PR_HEAD"])
    print("Owner-issued receipt verified")


if __name__ == "__main__":
    main()
