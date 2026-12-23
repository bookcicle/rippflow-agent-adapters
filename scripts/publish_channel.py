"""Publish an already signature-verified bundle, with the channel pointer last."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import tomllib

PREFIX = "rippflow-agent-adapters/v1"
ORIGIN_PREFIX = "prod/" + PREFIX
BASE = "https://images.bookcicle.com/" + PREFIX


def digest(body):
    return hashlib.sha256(body).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def plan(bundle, adapter, channel, sequence):
    require(adapter in ("agy", "codex") and channel in ("stable", "canary", "beta"), "bad selector")
    body = (bundle / "index.json").read_bytes()
    index = json.loads(body)
    require(index["channel"] == channel and index["sequence"] == int(sequence), "wrong channel or sequence")
    require(channel != "stable" or int(sequence) > 3, "stable must advance past bundled sequence 3")
    manifest = (bundle / "adapter.toml").read_bytes()
    info = tomllib.loads(manifest.decode())["adapter"]
    version = info["version"]
    require(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?", version), "invalid version")
    require(info["id"] == "official." + adapter, "unexpected manifest")
    matches = [r for r in index["adapters"] if r["adapterId"] == info["id"] and r["version"] == version]
    require(len(matches) == 1 and not matches[0].get("yanked"), "missing or yanked release")
    release = matches[0]
    objects = []
    for field, name, data, mime in (
        ("artifact", "adapter.wasm", (bundle / "adapter.wasm").read_bytes(), "application/wasm"),
        ("manifest", "adapter.toml", manifest, "application/toml"),
    ):
        path = f'adapters/{info["id"]}/{version}/{name}'
        require(release[field + "Uri"] == BASE + "/" + path, "unexpected release location")
        require(digest(data) == release[field + "Sha256"], "release digest mismatch")
        objects.append((path, data, mime))
    return objects, f"channels/{channel}/index.json", body


def publish(bundle, adapter, channel, sequence, predecessor, get, put):
    objects, key, index = plan(bundle, adapter, channel, sequence)
    current = get(key)
    if current and current[0] == index:
        return
    if predecessor == "bootstrap":
        require(current is None, "channel already exists")
    else:
        require(current and digest(current[0]) == predecessor, "channel changed since signing")
        require(json.loads(current[0])["sequence"] < int(sequence), "non-increasing sequence")
    for path, data, mime in objects:
        prior = get(path)
        if prior is None:
            put(path, data, mime, None)
        else:
            require(prior[0] == data, "immutable version already has different bytes")
    put(key, index, "application/json", current[1] if current else None)


def main():
    bucket = os.environ["REGISTRY_BUCKET"]
    require(bucket, "missing registry bucket")
    with tempfile.TemporaryDirectory() as work:
        file = Path(work) / "object"
        def command(op, key):
            return ["aws", "s3api", op, "--bucket", bucket, "--key", ORIGIN_PREFIX + "/" + key, "--output", "json"]

        def get(key):
            # Prefix-restricted ListBucket does not guarantee a 404 on GET.
            # Establish absence by listing the exact prefix. Never treat a 403 as missing.
            full = ORIGIN_PREFIX + "/" + key
            listing = subprocess.check_output(["aws", "s3api", "list-objects-v2", "--bucket", bucket,
                                               "--prefix", full, "--max-keys", "1", "--no-paginate", "--output", "json"])
            if not any(row["Key"] == full for row in json.loads(listing).get("Contents", [])):
                return None
            result = subprocess.run(command("get-object", key) + [str(file)], capture_output=True, text=True, check=True)
            return file.read_bytes(), json.loads(result.stdout)["ETag"]

        def put(key, data, mime, etag):
            file.write_bytes(data)
            condition = ["--if-match", etag] if etag else ["--if-none-match", "*"]
            cache = "max-age=60,must-revalidate" if key.endswith("index.json") else "max-age=31536000,immutable"
            subprocess.run(command("put-object", key) + ["--body", str(file), "--content-type", mime,
                           "--cache-control", cache] + condition, check=True)

        publish(Path("bundle"), os.environ["ADAPTER"], os.environ["CHANNEL"],
                os.environ["SEQUENCE"], os.environ["PREDECESSOR"], get, put)


if __name__ == "__main__":
    main()
