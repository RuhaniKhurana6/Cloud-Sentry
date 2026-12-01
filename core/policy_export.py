"""AccessForge — export the RBAC model as real AWS IAM / bucket policy JSON.

The generated documents grant, at the cloud level, exactly the permissions the
AccessForge engine grants — so the same rules could be enforced by AWS itself.
They are produced from ``evaluate_access`` (not re-implemented) and are
exported for review; AccessForge does not apply them to an AWS account.
"""

from __future__ import annotations

import json
from typing import Any

from core.access_control import effective_actions
from core.models import ALL_ACTIONS, Action, Role, StorageObject, User

S3_ACTIONS = {Action.READ: "s3:GetObject", Action.WRITE: "s3:PutObject", Action.DELETE: "s3:DeleteObject"}


def _arn(bucket: str, prefix: str, object_id: str) -> str:
    return f"arn:aws:s3:::{bucket}/{prefix}/objects/{object_id}/*"


def _statements(grants: dict[str, frozenset[Action]], bucket: str, prefix: str) -> list[dict[str, Any]]:
    """Group objects that share the same allowed actions into one statement each."""
    groups: dict[frozenset[Action], list[str]] = {}
    for object_id, actions in grants.items():
        if actions:
            groups.setdefault(actions, []).append(object_id)
    statements = []
    for actions, ids in sorted(groups.items(), key=lambda kv: -len(kv[0])):
        label = "".join(a.value[0] for a in ALL_ACTIONS if a in actions)
        statements.append({
            "Sid": f"AccessForge{label}",
            "Effect": "Allow",
            "Action": [S3_ACTIONS[a] for a in ALL_ACTIONS if a in actions],
            "Resource": sorted(_arn(bucket, prefix, i) for i in ids),
        })
    return statements


def user_policy(user: User, objects: list[StorageObject], bucket: str, prefix: str) -> dict[str, Any]:
    """IAM identity policy for one user: exactly what the engine allows them (ownership included)."""
    grants = {o.id: effective_actions(user, o) for o in objects}
    return {"Version": "2012-10-17", "Statement": _statements(grants, bucket, prefix)}


def role_policy(role: Role, objects: list[StorageObject], bucket: str, prefix: str) -> dict[str, Any]:
    """IAM role policy for a non-owner member of ``role``."""
    member = User(id="ROLE-MEMBER", name=f"any {role.value}", role=role)
    grants = {o.id: effective_actions(member, o) for o in objects}
    return {"Version": "2012-10-17", "Statement": _statements(grants, bucket, prefix)}


def bucket_policy(bucket: str, prefix: str) -> dict[str, Any]:
    """Baseline bucket policy: refuse unencrypted transport and non-TLS access to the app prefix."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/{prefix}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ],
    }


def to_json(document: dict[str, Any]) -> str:
    return json.dumps(document, indent=2)
