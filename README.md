# AccessForge — Cloud Storage with Role-Based Access Control

AccessForge is a working cloud-storage prototype built with Python and Streamlit. Users sign in, upload, open, download, replace and delete files. Every operation is checked by a role-based access-control (RBAC) engine and recorded in an audit log.

Files are stored either on the server's **local disk** (the default, no account needed) or in an **Amazon S3 bucket**. The same code also works with S3-compatible services such as MinIO.

## Features

- **Sign-in.** Each user signs in with a username and password. Passwords are stored as salted PBKDF2-SHA256 hashes, and suspended accounts cannot sign in.
- **Files.** Users see only the files they are allowed to open, and can open, preview (text, Markdown, CSV), download, upload, replace and delete files. Every action is authorized at the moment of use and audited.
- **Versioning.** Replacing a file keeps up to 10 previous versions when versioning is on.
- **Access Control** (Admin). Set each file's sensitivity, policy, allowed roles, owner and versioning. A live "who can access after saving" preview shows the effect first, and risk findings come with a one-click recommended fix.
- **Users** (Admin). Create users, change roles and status, reset passwords, and delete users. Deleted users' files are transferred to an Admin.
- **Security** (Admin):
  - Audit log with filters and CSV export.
  - Expected-vs-actual access matrix.
  - Unauthorized-access tests.
  - Security test suite, including a self-check against a deliberately faulty engine.
  - Least-privilege report.
  - Reset to the starting data.
- **My Account.** Profile, role permissions, password change and your own recent activity.
- **Light and dark themes.** Use the *Dark mode* switch in the sidebar or on the sign-in page. Each user's choice is kept for their session, including after signing out.
- **Live date and time.** Shown in the sidebar and on the sign-in page, in the viewer's own timezone.
- **Cloud services menu.** In the sidebar, with links to the console, documentation and free tier of **Amazon S3**, **Google Cloud Storage** and **Azure Blob Storage**. Each provider is marked *Connected*, *Supported* or *Reference only*. The Cloud Storage page also has a table mapping AccessForge's concepts to each cloud (bucket/container, private/public access, IAM/RBAC, signed URL/SAS, encryption, audit logs).
- **Amazon S3 backend.** When S3 is configured:
  - Files are stored as S3 objects, encrypted at rest (SSE-S3, AES-256).
  - Each file's access settings are mirrored as S3 object tags.
  - Downloads can use **pre-signed links that expire after 60 seconds**.
- **Cloud verification** (Admin). Checks that the real bucket agrees with AccessForge, including real **anonymous requests** to every file. See below.
- **Policy export** (Admin). Turns the RBAC model into real **AWS IAM policy JSON**, per user, per role, and a bucket baseline.

## Access-control model

**Role permissions** (the most each role can ever do):

| Role | Permissions |
|---|---|
| Admin | READ, WRITE, DELETE on every file |
| Manager | READ, WRITE, DELETE (delete only on files they own) |
| Employee | READ, WRITE (never delete) |
| Guest | READ only (cannot upload) |

**File policies:**

| Policy | Read | Write | Delete |
|---|---|---|---|
| `public-read` | Everyone | Owner, Admin | Owner, Admin |
| `private` | Owner, Admin | Owner, Admin | Owner, Admin |
| `role-restricted` | Roles in `allowed_roles`, owner, Admin | Managers in `allowed_roles`, owner, Admin | Owner, Admin |

**Decision order:**

1. The account must be active.
2. The action must be within the role's permissions.
3. An Admin is always allowed.
4. The owner is allowed, within their role's permissions.
5. Otherwise the file's policy decides.
6. Anything else is denied.

Files uploaded by non-admins are **private** to the uploader. Only an Admin can change who else can access a file.

## Verification

The Security page compares two independent sources:

- **Expected** decisions come from the security requirements: data sensitivity × role, plus ownership. They never look at a file's configured policy.
- **Actual** decisions come from the access-control engine.

| Sensitivity | Admin | Manager | Employee | Guest |
|---|---|---|---|---|
| Public | R W D | R | R | R |
| Internal | R W D | R W | R | — |
| Confidential | R W D | R W | — | — |
| Restricted | R W D | — | — | — |

Any mismatch is reported as FAIL:
- **Unexpected ALLOW** means data exposure, for example a Restricted file set to public-read.
- **Unexpected DENY** means over-restriction.

Unauthorized-access tests attempt every request that must be denied. With the starting data, all 135 checks pass.

## Cloud storage: how S3 is used

```text
User ──sign-in──► AccessForge (RBAC engine decides ALLOW / DENY, writes audit event)
                        │ only on ALLOW
                        ▼
             Amazon S3 bucket  (private, Block Public Access on, SSE-S3 encryption)
               accessforge/objects/<file id>/current        ← file content
               accessforge/objects/<file id>/versions/<n>   ← previous versions
               object tags: sensitivity, policy, owner, allowed-roles
```

- **AccessForge is the gatekeeper.** The bucket is never public. Every read and write goes through the RBAC engine, using one AWS identity with least-privilege rights.
- **Downloads.** After an ALLOW, the file is streamed by the app, or AWS issues a pre-signed link valid for 60 seconds.
- **Access metadata travels with the data** as S3 object tags, so it can be audited in AWS too.
- **Reset only touches the app's folder.** The admin "Reset all data" button deletes only keys under the app's prefix; nothing else in the bucket is touched.

## What makes this project different: two-layer verification

Most access-control demos only test their own code. AccessForge verifies at **two layers** and compares the results:

| Layer | Question | How |
|---|---|---|
| 1. Application | Does the RBAC engine make the right decisions? | Expected matrix from security requirements vs actual engine decisions, plus unauthorized-request tests (135 checks) and 37 hand-written cases. |
| 2. Cloud | Does the real cloud enforce what the app believes? | The bucket is inspected and **every file receives a real unauthenticated request**. S3 must answer *Access Denied*. |

The cloud layer runs these checks:

| Check | What it verifies |
|---|---|
| B1 | The bucket is reachable. |
| B2 | All four Block Public Access settings are on. |
| B3 | The bucket policy is not public. |
| F1 | Each file's content exists. |
| F2 | An anonymous request is denied. |
| F3 | The object ACL is private. |
| F4 | The S3 tags match AccessForge's settings (drift detection). |
| F5 | The file is encrypted at rest. |
| O1 | There are no untracked objects. |

If someone makes a file public directly in the AWS console, bypassing the app, check F2 reports it as **data exposure**. **Apply secure baseline** then fixes it. This was demonstrated against an S3-compatible server: before the fix an ordinary request with no credentials returned HTTP 200 (exposed), and after it returned HTTP 403.

**Policy export** closes the loop. The model is translated into AWS IAM policies, generated from the engine's own decisions, which you can apply so AWS enforces the same least-privilege rules natively.

## Cloud demo without an AWS account

```powershell
pip install -r requirements-dev.txt
python run_cloud_demo.py
```

This starts a local **S3 emulator** (moto) on `http://127.0.0.1:5055`, creates the bucket `accessforge-demo` with Block Public Access on, uploads the starting files, and launches AccessForge in cloud mode at `http://localhost:8501`. The sidebar shows **S3 emulator (local)**. Every run starts with a fresh bucket.

The emulator speaks the same S3 API as AWS, so the app's code is identical. Only the endpoint differs.

**Where to show it's cloud storage** (sign in as `alice` / `alice123`):

1. **Administration → Cloud Storage.** The storage service (provider, bucket, endpoint, region), plus the live bucket listing read straight from S3: object keys, sizes, AES-256 encryption and access tags, each mapped to its AccessForge file.
2. **Test anonymous access** on that page. Open a file's direct bucket URL without signing in; S3 answers **403 AccessDenied**.
3. **Files → open a file → Create secure S3 link.** A pre-signed URL issued by S3 that expires after 60 seconds.
4. **Demo: simulate a console misconfiguration** (emulator only) on the Cloud Storage page. This makes one file public directly in the bucket. Then:
   - the anonymous URL now downloads the file;
   - **Security → Cloud verification** reports the exposure;
   - **Apply secure baseline** fixes it, and the URL returns 403 again.

## Setting up Amazon S3

1. **Create a bucket.** In the AWS console (free tier covers 5 GB for 12 months), create a bucket, for example `accessforge-<yourname>`. Keep *Block all public access* ticked.
2. **Create the app's AWS user.** In IAM, create a user for the app (for example `accessforge-app`) with this least-privilege policy, replacing `BUCKET`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketPublicAccessBlock", "s3:PutBucketPublicAccessBlock",
                                   "s3:GetBucketPolicyStatus"],
     "Resource": "arn:aws:s3:::BUCKET"},
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:GetObjectTagging",
                                   "s3:PutObjectTagging", "s3:GetObjectAcl", "s3:PutObjectAcl"],
     "Resource": "arn:aws:s3:::BUCKET/accessforge/*"}
  ]
}
```

3. **Add the keys as secrets.** Create an access key for that user and put the settings in `.streamlit/secrets.toml` locally, or in *Streamlit Cloud → App settings → Secrets*. `.streamlit/secrets.toml.example` has the template:

```toml
ACCESSFORGE_STORAGE = "s3"
ACCESSFORGE_S3_BUCKET = "accessforge-yourname"
AWS_REGION = "ap-south-1"
AWS_ACCESS_KEY_ID = "AKIA..."
AWS_SECRET_ACCESS_KEY = "..."
```

4. **Restart and check.** Restart the app; the sidebar shows **Amazon S3**. The starting files are uploaded to the bucket automatically. Open *Security → Cloud verification* and run it.

Never commit `secrets.toml`; it's already in `.gitignore`.

## Getting started

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py            # http://localhost:8501
```

Starting accounts (change these passwords on the Users page):

| Username | Password | Role |
|---|---|---|
| alice | alice123 | Admin |
| bob | bob123 | Manager |
| charlie | charlie123 | Employee |
| david | david123 | Guest |
| eve | eve123 | Employee (suspended) |

## Testing

```powershell
pip install -r requirements-dev.txt
python -m pytest -q              # engine, verification, risk, storage, file service, sign-in, UI and S3 (emulated with moto)
python run_security_tests.py     # 37 security cases + access matrix + faulty-engine self-check
```

## Project structure

```text
app.py                  Entry point: sign-in gate, role-based navigation
core/
  models.py             Users, files, roles, policies, actions
  security.py           Password hashing and authentication
  policy.py             Role permissions, policy rules, security requirements
  access_control.py     evaluate_access() — the decision engine
  files.py              File service: authorize → audit → execute
  config.py             Storage configuration (local / S3)
  blob_store.py         File content backends: local disk and Amazon S3
  cloud_verify.py       Cloud-level checks against the real bucket, secure-baseline fix
  policy_export.py      RBAC model → AWS IAM / bucket policy JSON
views/cloud_storage.py  Admin page: storage service + live bucket contents
run_cloud_demo.py       One-command cloud demo (local S3 emulator + app)
  data_store.py         Users and file metadata (JSON), validation, reset
  audit.py              Audit log
  risk_engine.py        Misconfiguration findings and fixes
  verification.py       Expected matrix, unauthorized tests, test suite, least privilege
views/                  login, files, account, admin_access, admin_users, security
ui/                     Theme, components, splash animation, session sign-in
assets/logo.svg         Logo and browser tab icon
data/seed/              Starting accounts, file metadata and file contents
data/test_cases.json    Hand-written security test cases
tests/                  pytest suite
```

## Deployment (Streamlit Community Cloud)

1. Push the repository, including `data/seed/`, `data/test_cases.json`, `assets/` and `.streamlit/config.toml`.
2. Set the main file to `app.py`, with Python 3.10 or newer.

3. To keep file contents across restarts, configure Amazon S3 in the app's Secrets (see above).

Accounts and the audit log are kept as JSON on the app server. Streamlit Cloud's disk is temporary, so these reset to the starting data when the app restarts, even when file contents are in S3.

## Limitations

- Single-server prototype. Data is stored as JSON and files on local disk, with no locking for many simultaneous writers.
- There is no multi-factor authentication, no password-reset email and no session expiry beyond the browser session.
- In local-disk mode, files are not encrypted at rest. In S3 mode they are (SSE-S3).
- The S3 backend was tested against emulated S3 (moto, both in-process and as an HTTP server), not a live AWS account.
