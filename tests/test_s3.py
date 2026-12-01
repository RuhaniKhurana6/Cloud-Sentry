"""Amazon S3 backend, cloud-level verification and IAM policy export (S3 emulated with moto)."""

from __future__ import annotations

import shutil

import boto3
import pytest
from moto import mock_aws

from core.audit import AuditLog
from core.blob_store import S3BlobStore, object_tags
from core.cloud_verify import FAIL, PASS, harden, run_cloud_checks, summarise_checks
from core.config import StorageConfig, StorageConfigError, load_storage_config
from core.data_store import DataStore
from core.files import FileService
from core.models import AccessPolicy, Role, Sensitivity
from core.policy_export import role_policy, user_policy
from tests.conftest import ROOT

BUCKET = "accessforge-test-bucket"


@pytest.fixture()
def aws(monkeypatch):
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1"}.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        boto3.client("s3", region_name="us-east-1").create_bucket(Bucket=BUCKET)
        yield


@pytest.fixture()
def s3_store(aws, tmp_path):
    shutil.copytree(ROOT / "data" / "seed", tmp_path / "seed")
    blobs = S3BlobStore(StorageConfig(backend="s3", bucket=BUCKET, region="us-east-1", prefix="af"))
    store = DataStore(tmp_path, blobs=blobs)
    store.load()
    return store


@pytest.fixture()
def svc(s3_store, tmp_path):
    return FileService(s3_store, AuditLog(tmp_path / "audit.json"))


def _people(store):
    users, objects = store.load()
    return {u.name: u for u in users}, {o.name: o for o in objects}


def test_config(monkeypatch):
    monkeypatch.delenv("ACCESSFORGE_STORAGE", raising=False)
    assert load_storage_config().backend == "local"
    monkeypatch.setenv("ACCESSFORGE_STORAGE", "s3")
    monkeypatch.delenv("ACCESSFORGE_S3_BUCKET", raising=False)
    with pytest.raises(StorageConfigError):
        load_storage_config()
    monkeypatch.setenv("ACCESSFORGE_S3_BUCKET", "b")
    assert load_storage_config().is_s3


def test_seed_uploaded_encrypted_and_tagged(s3_store):
    _, objects = s3_store.load()
    client = s3_store.blobs.client
    for o in objects:
        head = client.head_object(Bucket=BUCKET, Key=f"af/objects/{o.id}/current")
        assert head["ContentLength"] == o.size_bytes and head["ServerSideEncryption"] == "AES256"
        assert s3_store.blobs.read_tags(o.id) == object_tags(o)


def test_operations_go_through_rbac(svc, s3_store):
    users, files = _people(s3_store)
    result, data = svc.download(users["Bob"], files["financial_records.csv"])
    assert result.allowed and data.startswith(b"quarter")
    assert not svc.download(users["David"], files["student_records.csv"])[0].allowed
    assert not svc.delete(users["Bob"], files["salary_data.csv"]).allowed
    assert svc.replace(users["Bob"], files["company_policy.md"], b"v2").allowed
    assert s3_store.blobs.read(files["company_policy.md"].id) == b"v2"
    assert len(s3_store.blobs.versions(files["company_policy.md"].id)) == 1


def test_signed_url_only_after_authorization(svc, s3_store):
    users, files = _people(s3_store)
    ok, url = svc.signed_url(users["Bob"], files["financial_records.csv"])
    assert ok.allowed and url and ("X-Amz-Signature" in url or "Signature=" in url)
    denied, none = svc.signed_url(users["David"], files["financial_records.csv"])
    assert not denied.allowed and none is None


def test_policy_change_updates_s3_tags(svc, s3_store):
    users, files = _people(s3_store)
    svc.update_access(users["Alice"], files["salary_data.csv"], allowed_roles=(Role.ADMIN, Role.MANAGER, Role.EMPLOYEE))
    tags = s3_store.blobs.read_tags(files["salary_data.csv"].id)
    assert tags["allowed-roles"] == "Admin+Manager+Employee"


def test_upload_and_delete_on_s3(svc, s3_store):
    users, _ = _people(s3_store)
    created = svc.upload(users["Charlie"], "notes.txt", b"hello", Sensitivity.INTERNAL)
    assert s3_store.blobs.read(created.id) == b"hello"
    assert svc.delete(users["Alice"], created).allowed and not s3_store.blobs.exists(created.id)


def test_cloud_checks_pass_after_hardening(s3_store):
    _, objects = s3_store.load()
    before = summarise_checks(run_cloud_checks(s3_store.blobs, objects))
    assert before[FAIL] == 1  # B2: Block Public Access not yet configured on a fresh bucket
    harden(s3_store.blobs, objects)
    checks = run_cloud_checks(s3_store.blobs, objects)
    assert summarise_checks(checks)[FAIL] == 0
    anon = [c for c in checks if c.check_id == "F2"]
    assert len(anon) == len(objects) and all(c.result == PASS and c.actual == "DENY" for c in anon)


def test_public_acl_drift_is_detected_and_fixed(s3_store):
    _, objects = s3_store.load()
    target = next(o for o in objects if o.name == "student_records.csv")
    # Someone makes the object public directly in the AWS console, bypassing AccessForge.
    s3_store.blobs.client.put_object_acl(Bucket=BUCKET, Key=s3_store.blobs.key(target.id), ACL="public-read")
    checks = {(c.check_id, c.target): c for c in run_cloud_checks(s3_store.blobs, objects)}
    assert checks[("F2", target.name)].result == FAIL and checks[("F2", target.name)].actual == "ALLOW"
    assert checks[("F3", target.name)].result == FAIL
    harden(s3_store.blobs, objects)
    checks = {(c.check_id, c.target): c for c in run_cloud_checks(s3_store.blobs, objects)}
    assert checks[("F2", target.name)].result == PASS


def test_tag_drift_detected(s3_store):
    _, objects = s3_store.load()
    target = objects[0]
    s3_store.blobs.client.put_object_tagging(Bucket=BUCKET, Key=s3_store.blobs.key(target.id),
                                             Tagging={"TagSet": [{"Key": "policy", "Value": "public-read"}]})
    f4 = next(c for c in run_cloud_checks(s3_store.blobs, objects) if c.check_id == "F4" and c.target == target.name)
    assert f4.result == FAIL


def test_wipe_only_touches_app_prefix(s3_store):
    client = s3_store.blobs.client
    client.put_object(Bucket=BUCKET, Key="other-team/report.txt", Body=b"keep me")
    s3_store.reset_to_seed()
    assert client.get_object(Bucket=BUCKET, Key="other-team/report.txt")["Body"].read() == b"keep me"
    assert all(s3_store.blobs.exists(o.id) for o in s3_store.load_objects())


def test_iam_policy_export_matches_engine(s3_store):
    users, files = _people(s3_store)
    david = user_policy(users["David"], list(files.values()), BUCKET, "af")
    assert len(david["Statement"]) == 1
    stmt = david["Statement"][0]
    assert stmt["Action"] == ["s3:GetObject"]
    assert stmt["Resource"] == [f"arn:aws:s3:::{BUCKET}/af/objects/{files['public_notice.txt'].id}/*"]
    manager = role_policy(Role.MANAGER, list(files.values()), BUCKET, "af")
    actions = {a for s in manager["Statement"] for a in s["Action"]}
    assert "s3:DeleteObject" not in actions  # a non-owner Manager can never delete
    assert files["student_records.csv"].policy == AccessPolicy.PRIVATE
    assert not any(files["student_records.csv"].id in r for s in manager["Statement"] for r in s["Resource"])


# ---------------------------------------------------------------------- UI on S3
@pytest.fixture()
def s3_app_env(aws, tmp_path, monkeypatch):
    shutil.copytree(ROOT / "data" / "seed", tmp_path / "seed")
    monkeypatch.setenv("ACCESSFORGE_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("ACCESSFORGE_STORAGE", "s3")
    monkeypatch.setenv("ACCESSFORGE_S3_BUCKET", BUCKET)
    monkeypatch.setenv("ACCESSFORGE_S3_PREFIX", "ui")
    return tmp_path


def _view(name: str, user_id: str):
    from streamlit.testing.v1 import AppTest

    at = AppTest.from_string(f"import sys; sys.path.insert(0, r'{ROOT}')\nfrom views import {name}\n{name}.render()\n",
                             default_timeout=60)
    at.session_state["af_user_id"] = user_id
    return at


def test_ui_cloud_verification_runs_on_s3(s3_app_env):
    at = _view("security", "U001").run()
    next(b for b in at.button if b.label == "Run cloud verification").click().run()
    assert not at.exception
    text = " ".join(m.value for m in at.markdown)
    assert "Block Public Access" in text or "B2" in text
    next(b for b in at.button if b.label == "Apply secure baseline to the bucket").click().run()
    assert not at.exception
    assert "Cloud verified" in " ".join(m.value for m in at.markdown)


def test_ui_signed_link_on_s3(s3_app_env):
    at = _view("files", "U002")
    at.session_state["files_selected"] = "OBJ004"
    at.run()
    next(b for b in at.button if b.label == "Open").click().run()
    next(b for b in at.button if b.label.startswith("Create secure S3 link")).click().run()
    assert not at.exception
    assert any("Pre-signed by AWS" in c.value for c in at.caption)


def test_list_entries_and_info(s3_store):
    entries = s3_store.blobs.list_entries()
    current = [e for e in entries if e.kind == "current"]
    assert len(current) == 9 and all(e.encryption == "AES256" for e in current)
    assert all(e.tags.get("policy") for e in current)
    assert s3_store.blobs.info()["Bucket"] == BUCKET and s3_store.blobs.provider == "Amazon S3"


def test_simulated_misconfiguration_is_emulator_only(s3_store):
    from core.cloud_verify import NotAnEmulator, simulate_console_misconfiguration

    with pytest.raises(NotAnEmulator):  # default AWS endpoint → refuses
        simulate_console_misconfiguration(s3_store.blobs, "OBJ008")
    emu = S3BlobStore(StorageConfig(backend="s3", bucket=BUCKET, prefix="af", endpoint_url="http://127.0.0.1:5055"),
                      client=s3_store.blobs.client)
    assert emu.is_emulator and emu.provider == "S3 emulator (local)"
    simulate_console_misconfiguration(emu, "OBJ008")
    _, objects = s3_store.load()
    f2 = next(c for c in run_cloud_checks(s3_store.blobs, objects) if c.check_id == "F2" and c.target == "student_records.csv")
    assert f2.result == FAIL


def test_ui_cloud_storage_page(s3_app_env):
    at = _view("cloud_storage", "U001").run()
    assert not at.exception
    assert any("objects/OBJ001/current" in m.value for m in at.markdown)


def test_ui_cloud_storage_page_local(tmp_path, monkeypatch):
    shutil.copytree(ROOT / "data" / "seed", tmp_path / "seed")
    monkeypatch.setenv("ACCESSFORGE_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("ACCESSFORGE_STORAGE", raising=False)
    at = _view("cloud_storage", "U001").run()
    assert not at.exception and any("local disk" in m.value for m in at.markdown)
