"""AccessForge — storage configuration (read from environment variables).

Local disk (default)::

    ACCESSFORGE_STORAGE=local

Amazon S3 (or any S3-compatible service such as MinIO)::

    ACCESSFORGE_STORAGE=s3
    ACCESSFORGE_S3_BUCKET=my-accessforge-bucket
    AWS_REGION=ap-south-1
    AWS_ACCESS_KEY_ID=...            # standard AWS credential variables
    AWS_SECRET_ACCESS_KEY=...
    ACCESSFORGE_S3_PREFIX=accessforge          # optional key prefix inside the bucket
    ACCESSFORGE_S3_ENDPOINT=http://localhost:9000   # optional, for MinIO / S3-compatible services

On Streamlit Community Cloud put the same keys in App settings → Secrets.
"""

from __future__ import annotations

import os
from dataclasses import dataclass


class StorageConfigError(RuntimeError):
    """Raised when the storage configuration is incomplete."""


@dataclass(frozen=True)
class StorageConfig:
    backend: str = "local"
    bucket: str = ""
    region: str = "us-east-1"
    prefix: str = "accessforge"
    endpoint_url: str | None = None

    @property
    def is_s3(self) -> bool:
        return self.backend == "s3"


def load_storage_config() -> StorageConfig:
    backend = (os.environ.get("ACCESSFORGE_STORAGE") or "local").strip().lower()
    if backend not in ("local", "s3"):
        raise StorageConfigError(f"ACCESSFORGE_STORAGE must be 'local' or 's3', not '{backend}'.")
    if backend == "local":
        return StorageConfig()
    bucket = (os.environ.get("ACCESSFORGE_S3_BUCKET") or "").strip()
    if not bucket:
        raise StorageConfigError("ACCESSFORGE_STORAGE=s3 requires ACCESSFORGE_S3_BUCKET.")
    return StorageConfig(
        backend="s3",
        bucket=bucket,
        region=(os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION") or "us-east-1").strip(),
        prefix=(os.environ.get("ACCESSFORGE_S3_PREFIX") or "accessforge").strip().strip("/") or "accessforge",
        endpoint_url=(os.environ.get("ACCESSFORGE_S3_ENDPOINT") or "").strip() or None,
    )
