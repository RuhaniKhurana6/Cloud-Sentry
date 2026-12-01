"""AccessForge — file content storage backends.

Two interchangeable backends with the same interface:

* ``LocalBlobStore`` — files on the server's disk (``data/storage/<id>/...``).
* ``S3BlobStore``    — files in an Amazon S3 bucket (or S3-compatible service).

Keys are always derived from the file ID, never from user-supplied names::

    <id>/current            latest content
    <id>/versions/<n>       previous versions (when versioning is on)

The S3 backend also stores each file's access metadata as S3 object tags,
encrypts content at rest (SSE-S3, AES-256) and can issue short-lived
pre-signed download links.
"""

from __future__ import annotations

import functools
import os
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from core.config import StorageConfig

if TYPE_CHECKING:
    from core.models import StorageObject

MAX_VERSIONS = 10


@dataclass(frozen=True)
class Version:
    number: int
    saved_at: str
    size_bytes: int


@dataclass(frozen=True)
class StoredEntry:
    """One raw item as the storage backend sees it (used by the Cloud Storage page)."""

    key: str
    object_id: str
    kind: str  # "current" or "version"
    size_bytes: int
    modified: str
    encryption: str
    tags: dict[str, str]


def _check_id(object_id: str) -> str:
    if not object_id or any(c in object_id for c in "/\\.: "):
        raise ValueError(f"Invalid object id '{object_id}'.")
    return object_id


def object_tags(obj: "StorageObject") -> dict[str, str]:
    """Access metadata written to S3 object tags (S3 tag values cannot contain commas)."""
    return {
        "accessforge-id": obj.id,
        "sensitivity": obj.sensitivity.value,
        "policy": obj.policy.value,
        "owner": obj.owner,
        "allowed-roles": "+".join(r.value for r in obj.allowed_roles) or "none",
    }


# ---------------------------------------------------------------------------
# Local disk
# ---------------------------------------------------------------------------
class LocalBlobStore:
    kind = "local"
    supports_presign = False

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)

    provider = "Local disk"
    is_emulator = False

    @property
    def location(self) -> str:
        return "Local disk"

    def info(self) -> dict[str, str]:
        return {"Provider": "Local disk (server file system)", "Path": str(self.root), "Encryption at rest": "none"}

    def list_entries(self) -> list[StoredEntry]:
        out: list[StoredEntry] = []
        if not self.root.is_dir():
            return out
        for path in sorted(self.root.rglob("*")):
            if not path.is_file() or path.name.startswith("."):
                continue
            rel = path.relative_to(self.root).as_posix()
            stat = path.stat()
            out.append(StoredEntry(rel, rel.split("/", 1)[0], "version" if "/versions/" in rel else "current",
                                   stat.st_size, datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"), "none", {}))
        return out

    def _dir(self, object_id: str) -> Path:
        return self.root / _check_id(object_id)

    def exists(self, object_id: str) -> bool:
        return (self._dir(object_id) / "current").is_file()

    def existing_ids(self) -> set[str]:
        if not self.root.is_dir():
            return set()
        return {p.name for p in self.root.iterdir() if (p / "current").is_file()}

    def read(self, object_id: str) -> bytes:
        return (self._dir(object_id) / "current").read_bytes()

    def write(self, object_id: str, data: bytes, keep_previous: bool = False) -> None:
        folder = self._dir(object_id)
        folder.mkdir(parents=True, exist_ok=True)
        current = folder / "current"
        if keep_previous and current.exists():
            versions = folder / "versions"
            versions.mkdir(exist_ok=True)
            numbers = sorted(int(p.name) for p in versions.iterdir() if p.name.isdigit())
            shutil.copy2(current, versions / str((numbers[-1] if numbers else 0) + 1))
            for old in numbers[: max(0, len(numbers) + 1 - MAX_VERSIONS)]:
                (versions / str(old)).unlink(missing_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".upload-")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            os.replace(tmp, current)
        finally:
            if os.path.exists(tmp):
                os.remove(tmp)

    def versions(self, object_id: str) -> list[Version]:
        folder = self._dir(object_id) / "versions"
        if not folder.is_dir():
            return []
        out = []
        for p in folder.iterdir():
            if p.name.isdigit():
                stat = p.stat()
                out.append(Version(int(p.name), datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M"), stat.st_size))
        return sorted(out, key=lambda v: -v.number)

    def read_version(self, object_id: str, number: int) -> bytes:
        return (self._dir(object_id) / "versions" / str(int(number))).read_bytes()

    def delete(self, object_id: str) -> None:
        shutil.rmtree(self._dir(object_id), ignore_errors=True)

    def wipe(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)
        self.root.mkdir(parents=True, exist_ok=True)

    def used_bytes(self) -> int:
        if not self.root.exists():
            return 0
        return sum(p.stat().st_size for p in self.root.rglob("*") if p.is_file())

    def sync_metadata(self, obj: "StorageObject") -> None:  # metadata lives in objects.json only
        return None

    def presigned_url(self, object_id: str, filename: str, expires: int = 60) -> str | None:
        return None


# ---------------------------------------------------------------------------
# Amazon S3
# ---------------------------------------------------------------------------
class S3BlobStore:
    kind = "s3"
    supports_presign = True

    def __init__(self, config: StorageConfig, client: Any | None = None) -> None:
        self.config = config
        self.bucket = config.bucket
        self.prefix = config.prefix
        self.client = client or _shared_client(config.region, config.endpoint_url)

    @property
    def is_emulator(self) -> bool:
        """True when connected to a local S3-compatible emulator rather than AWS."""
        from urllib.parse import urlparse

        host = urlparse(self.config.endpoint_url or "").hostname or ""
        return host in ("localhost", "127.0.0.1", "::1")

    @property
    def provider(self) -> str:
        if self.is_emulator:
            return "S3 emulator (local)"
        return "Amazon S3" if not self.config.endpoint_url else "S3-compatible service"

    @property
    def location(self) -> str:
        return f"{self.provider} · s3://{self.bucket}/{self.prefix}/"

    def info(self) -> dict[str, str]:
        return {
            "Provider": self.provider,
            "Bucket": self.bucket,
            "Region": self.config.region,
            "Endpoint": self.config.endpoint_url or f"https://s3.{self.config.region}.amazonaws.com",
            "Key prefix": self.objects_prefix(),
            "Encryption at rest": "SSE-S3 (AES-256) on every upload",
        }

    def list_entries(self) -> list[StoredEntry]:
        """Raw listing straight from the bucket, with encryption and tags for each object."""
        head = self.objects_prefix()
        out: list[StoredEntry] = []
        for item in self._list(head):
            key = item["Key"]
            rel = key[len(head):]
            oid = rel.split("/", 1)[0]
            is_current = key.endswith("/current")
            meta = self.client.head_object(Bucket=self.bucket, Key=key)
            tags = self.read_tags_key(key) if is_current else {}
            out.append(StoredEntry(key, oid, "current" if is_current else "version", int(item["Size"]),
                                   item["LastModified"].strftime("%Y-%m-%d %H:%M"),
                                   meta.get("ServerSideEncryption") or "none", tags))
        return out

    def read_tags_key(self, key: str) -> dict[str, str]:
        tags = self.client.get_object_tagging(Bucket=self.bucket, Key=key)["TagSet"]
        return {t["Key"]: t["Value"] for t in tags}

    def public_access_block(self) -> dict[str, bool] | None:
        from botocore.exceptions import ClientError

        try:
            return self.client.get_public_access_block(Bucket=self.bucket)["PublicAccessBlockConfiguration"]
        except ClientError:
            return None

    # keys ----------------------------------------------------------------
    def objects_prefix(self) -> str:
        return f"{self.prefix}/objects/"

    def key(self, object_id: str, part: str = "current") -> str:
        return f"{self.objects_prefix()}{_check_id(object_id)}/{part}"

    def object_arn(self, object_id: str) -> str:
        return f"arn:aws:s3:::{self.bucket}/{self.objects_prefix()}{object_id}/*"

    def _list(self, prefix: str) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        for page in self.client.get_paginator("list_objects_v2").paginate(Bucket=self.bucket, Prefix=prefix):
            items.extend(page.get("Contents", []))
        return items

    def _delete_keys(self, keys: list[str]) -> None:
        for i in range(0, len(keys), 1000):
            chunk = keys[i : i + 1000]
            if chunk:
                self.client.delete_objects(Bucket=self.bucket, Delete={"Objects": [{"Key": k} for k in chunk], "Quiet": True})

    # interface ------------------------------------------------------------
    def check_connection(self) -> None:
        self.client.head_bucket(Bucket=self.bucket)

    def exists(self, object_id: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self.client.head_object(Bucket=self.bucket, Key=self.key(object_id))
            return True
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") in ("404", "NoSuchKey", "NotFound"):
                return False
            raise

    def existing_ids(self) -> set[str]:
        """IDs with current content — one LIST call instead of one HEAD per file."""
        head = self.objects_prefix()
        return {i["Key"][len(head):].split("/", 1)[0] for i in self._list(head) if i["Key"].endswith("/current")}

    def read(self, object_id: str) -> bytes:
        return self.client.get_object(Bucket=self.bucket, Key=self.key(object_id))["Body"].read()

    def write(self, object_id: str, data: bytes, keep_previous: bool = False) -> None:
        if keep_previous and self.exists(object_id):
            numbers = sorted(v.number for v in self.versions(object_id))
            nxt = (numbers[-1] if numbers else 0) + 1
            self.client.copy_object(
                Bucket=self.bucket,
                CopySource={"Bucket": self.bucket, "Key": self.key(object_id)},
                Key=self.key(object_id, f"versions/{nxt:06d}"),
                ServerSideEncryption="AES256",
            )
            stale = numbers[: max(0, len(numbers) + 1 - MAX_VERSIONS)]
            self._delete_keys([self.key(object_id, f"versions/{n:06d}") for n in stale])
        self.client.put_object(Bucket=self.bucket, Key=self.key(object_id), Body=data, ServerSideEncryption="AES256")

    def versions(self, object_id: str) -> list[Version]:
        out = []
        for item in self._list(self.key(object_id, "versions/")):
            tail = item["Key"].rsplit("/", 1)[-1]
            if tail.isdigit():
                out.append(Version(int(tail), item["LastModified"].strftime("%Y-%m-%d %H:%M"), int(item["Size"])))
        return sorted(out, key=lambda v: -v.number)

    def read_version(self, object_id: str, number: int) -> bytes:
        return self.client.get_object(Bucket=self.bucket, Key=self.key(object_id, f"versions/{int(number):06d}"))["Body"].read()

    def delete(self, object_id: str) -> None:
        self._delete_keys([i["Key"] for i in self._list(f"{self.objects_prefix()}{_check_id(object_id)}/")])

    def wipe(self) -> None:
        """Delete every key under this app's prefix only — other bucket contents are untouched."""
        self._delete_keys([i["Key"] for i in self._list(self.objects_prefix())])

    def used_bytes(self) -> int:
        return sum(int(i["Size"]) for i in self._list(self.objects_prefix()))

    def sync_metadata(self, obj: "StorageObject") -> None:
        if self.exists(obj.id):
            self.client.put_object_tagging(
                Bucket=self.bucket, Key=self.key(obj.id),
                Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in object_tags(obj).items()]},
            )

    def read_tags(self, object_id: str) -> dict[str, str]:
        return self.read_tags_key(self.key(object_id))

    def presigned_url(self, object_id: str, filename: str, expires: int = 60) -> str:
        return self.client.generate_presigned_url(
            "get_object",
            Params={"Bucket": self.bucket, "Key": self.key(object_id),
                    "ResponseContentDisposition": f'attachment; filename="{filename}"'},
            ExpiresIn=expires,
        )

    def anonymous_client(self) -> Any:
        import boto3
        from botocore import UNSIGNED
        from botocore.config import Config

        return boto3.client("s3", region_name=self.config.region, endpoint_url=self.config.endpoint_url,
                            config=Config(signature_version=UNSIGNED))


@functools.lru_cache(maxsize=4)
def _shared_client(region: str, endpoint_url: str | None) -> Any:
    """One reusable (thread-safe) boto3 client per region/endpoint instead of one per page load."""
    import boto3  # imported lazily so the local backend never needs AWS libraries

    return boto3.client("s3", region_name=region, endpoint_url=endpoint_url)


def make_blob_store(config: StorageConfig, data_dir: Path) -> LocalBlobStore | S3BlobStore:
    if config.is_s3:
        return S3BlobStore(config)
    return LocalBlobStore(data_dir / "storage")
