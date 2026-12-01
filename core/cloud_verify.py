"""AccessForge — cloud-level verification against the real S3 bucket.

App-level verification (``core.verification``) proves the RBAC engine makes the
right decisions. This module proves the *cloud* agrees: it inspects the bucket
and sends real unauthenticated requests, exactly as an outsider on the internet
would, to confirm no file is reachable without going through AccessForge.

Checks
  B1  Bucket reachable with the app's credentials
  B2  S3 Block Public Access fully enabled
  B3  No public bucket policy
  F1  File content exists in the bucket
  F2  Anonymous GET is denied                     (unauthorized request test)
  F3  Object ACL grants nothing to AllUsers/AuthenticatedUsers
  F4  Object tags match AccessForge metadata      (configuration drift)
  F5  Server-side encryption at rest
  O1  No untracked objects under the app prefix
"""

from __future__ import annotations

from dataclasses import dataclass
from core.blob_store import S3BlobStore, object_tags
from core.models import StorageObject

PUBLIC_GROUPS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)
PASS, FAIL, WARN = "PASS", "FAIL", "WARNING"


@dataclass(frozen=True)
class CloudCheck:
    check_id: str
    check: str
    target: str
    expected: str
    actual: str
    result: str
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {"Check": f"{self.check_id} · {self.check}", "Target": self.target, "Expected": self.expected,
                "Actual": self.actual, "Result": self.result, "Detail": self.detail}


def _code(exc: Exception) -> str:
    return str(getattr(exc, "response", {}).get("Error", {}).get("Code", type(exc).__name__))


def run_cloud_checks(store: S3BlobStore, objects: list[StorageObject]) -> list[CloudCheck]:
    from botocore.exceptions import BotoCoreError, ClientError

    c, bucket = store.client, store.bucket
    out: list[CloudCheck] = []

    # B1 -------------------------------------------------------------------
    try:
        c.head_bucket(Bucket=bucket)
        out.append(CloudCheck("B1", "Bucket reachable", bucket, "reachable", "reachable", PASS))
    except (ClientError, BotoCoreError) as exc:
        out.append(CloudCheck("B1", "Bucket reachable", bucket, "reachable", _code(exc), FAIL, str(exc)[:160]))
        return out

    # B2 -------------------------------------------------------------------
    try:
        cfg = c.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        off = [k for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets") if not cfg.get(k)]
        out.append(CloudCheck("B2", "Block Public Access", bucket, "all 4 settings on",
                              "all on" if not off else f"off: {', '.join(off)}", PASS if not off else FAIL))
    except ClientError as exc:
        out.append(CloudCheck("B2", "Block Public Access", bucket, "all 4 settings on", "not configured", FAIL, _code(exc)))

    # B3 -------------------------------------------------------------------
    try:
        public = c.get_bucket_policy_status(Bucket=bucket)["PolicyStatus"]["IsPublic"]
        out.append(CloudCheck("B3", "Bucket policy not public", bucket, "not public", "public" if public else "not public",
                              FAIL if public else PASS))
    except ClientError as exc:
        if _code(exc) == "NoSuchBucketPolicy":
            out.append(CloudCheck("B3", "Bucket policy not public", bucket, "not public", "no bucket policy", PASS))
        else:
            out.append(CloudCheck("B3", "Bucket policy not public", bucket, "not public", _code(exc), WARN))

    # Per file ---------------------------------------------------------------
    anon = store.anonymous_client()
    tracked = set()
    for obj in objects:
        key = store.key(obj.id)
        tracked.add(f"{store.objects_prefix()}{obj.id}/")
        try:
            head = c.head_object(Bucket=bucket, Key=key)
        except ClientError as exc:
            out.append(CloudCheck("F1", "Content exists", obj.name, "present", _code(exc), FAIL))
            continue
        out.append(CloudCheck("F1", "Content exists", obj.name, "present", f"{head['ContentLength']} bytes", PASS))

        try:
            anon.get_object(Bucket=bucket, Key=key)
            out.append(CloudCheck("F2", "Anonymous request denied", obj.name, "DENY", "ALLOW", FAIL,
                                  "Anyone on the internet can download this file without signing in."))
        except ClientError as exc:
            code = _code(exc)
            denied = code in ("AccessDenied", "403", "AllAccessDisabled")
            out.append(CloudCheck("F2", "Anonymous request denied", obj.name, "DENY", "DENY" if denied else code,
                                  PASS if denied else WARN, f"S3 answered {code}"))
        except BotoCoreError as exc:
            out.append(CloudCheck("F2", "Anonymous request denied", obj.name, "DENY", "error", WARN, str(exc)[:120]))

        try:
            grants = c.get_object_acl(Bucket=bucket, Key=key)["Grants"]
            public = [g["Permission"] for g in grants if g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS]
            out.append(CloudCheck("F3", "Object ACL private", obj.name, "no public grants",
                                  "public: " + ", ".join(public) if public else "private", FAIL if public else PASS))
        except ClientError as exc:  # buckets with ACLs disabled (BucketOwnerEnforced) are private by design
            out.append(CloudCheck("F3", "Object ACL private", obj.name, "no public grants",
                                  "ACLs disabled" if _code(exc) == "AccessControlListNotSupported" else _code(exc),
                                  PASS if _code(exc) == "AccessControlListNotSupported" else WARN))

        try:
            tags = store.read_tags(obj.id)
            want = object_tags(obj)
            diff = [k for k, v in want.items() if tags.get(k) != v]
            out.append(CloudCheck("F4", "Tags match app metadata", obj.name, "in sync",
                                  "in sync" if not diff else f"drift: {', '.join(diff)}", PASS if not diff else FAIL,
                                  "" if not diff else "The object's access tags in S3 differ from AccessForge."))
        except ClientError as exc:
            out.append(CloudCheck("F4", "Tags match app metadata", obj.name, "in sync", _code(exc), WARN))

        sse = head.get("ServerSideEncryption")
        out.append(CloudCheck("F5", "Encrypted at rest", obj.name, "AES256 or aws:kms", sse or "none", PASS if sse else WARN))

    # O1 -------------------------------------------------------------------
    stray = sorted({i["Key"] for i in store._list(store.objects_prefix())
                    if not any(i["Key"].startswith(t) for t in tracked)})
    out.append(CloudCheck("O1", "No untracked objects", store.objects_prefix(), "0 untracked", f"{len(stray)} untracked",
                           PASS if not stray else WARN, ", ".join(stray[:5])))
    return out


def summarise_checks(checks: list[CloudCheck]) -> dict[str, int]:
    return {r: sum(c.result == r for c in checks) for r in (PASS, FAIL, WARN)}


def harden(store: S3BlobStore, objects: list[StorageObject]) -> list[str]:
    """Fix cloud-level drift: enable Block Public Access, make object ACLs private, re-sync tags."""
    from botocore.exceptions import ClientError

    actions: list[str] = []
    store.client.put_public_access_block(
        Bucket=store.bucket,
        PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True,
                                        "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
    )
    actions.append("Enabled all four Block Public Access settings on the bucket.")
    for obj in objects:
        if not store.exists(obj.id):
            continue
        try:
            store.client.put_object_acl(Bucket=store.bucket, Key=store.key(obj.id), ACL="private")
        except ClientError as exc:
            if _code(exc) != "AccessControlListNotSupported":
                raise
        store.sync_metadata(obj)
    actions.append(f"Set {len(objects)} object ACL(s) to private and re-synced access tags.")
    return actions


class NotAnEmulator(RuntimeError):
    """Raised when a demo-only action is attempted against a real cloud endpoint."""


def simulate_console_misconfiguration(store: S3BlobStore, object_id: str) -> list[str]:
    """DEMO ONLY: reproduce a typical manual mistake made in a cloud console.

    Turns Block Public Access off and makes one object's ACL public-read — the way
    real data leaks happen when someone edits a bucket directly. Refuses to run
    against anything except a local S3 emulator so it can never expose real data.
    """
    if not store.is_emulator:
        raise NotAnEmulator("This demo action only runs against a local S3 emulator, never a real cloud account.")
    store.client.put_public_access_block(
        Bucket=store.bucket,
        PublicAccessBlockConfiguration={"BlockPublicAcls": False, "IgnorePublicAcls": False,
                                        "BlockPublicPolicy": False, "RestrictPublicBuckets": False},
    )
    store.client.put_object_acl(Bucket=store.bucket, Key=store.key(object_id), ACL="public-read")
    return ["Turned Block Public Access OFF on the bucket.", f"Set the ACL of {store.key(object_id)} to public-read."]
