"""Run AccessForge against a local S3 cloud emulator — no AWS account needed.

Usage:
    pip install -r requirements-dev.txt      # once (installs the moto S3 emulator)
    python run_cloud_demo.py                 # then open http://localhost:8501

What it does:
  1. Starts an S3-compatible emulator (moto) on http://127.0.0.1:5055.
  2. Creates the bucket "accessforge-demo" with Block Public Access ON (AWS's default).
  3. Starts AccessForge with ACCESSFORGE_STORAGE=s3 pointing at that bucket.
     The starting files are uploaded to the bucket automatically.

The emulator keeps data in memory, so every run starts with a fresh bucket and
fresh demo data (kept separately in data/cloud-demo/ — your normal data is untouched).
Press Ctrl+C to stop both.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUCKET = "accessforge-demo"


def wait_for(url: str, seconds: int = 30) -> bool:
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2):
                return True
        except Exception:
            time.sleep(0.5)
    return False


def main() -> int:
    sys.stdout.reconfigure(line_buffering=True, encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", type=int, default=8501, help="AccessForge port (default 8501)")
    parser.add_argument("--s3-port", type=int, default=5055, help="S3 emulator port (default 5055)")
    args = parser.parse_args()

    if importlib.util.find_spec("boto3") is None or importlib.util.find_spec("moto") is None:
        print("The cloud demo needs boto3 and moto. Run:  pip install -r requirements-dev.txt")
        return 1
    import boto3

    endpoint = f"http://127.0.0.1:{args.s3_port}"
    demo_dir = ROOT / "data" / "cloud-demo"
    shutil.rmtree(demo_dir, ignore_errors=True)
    shutil.copytree(ROOT / "data" / "seed", demo_dir / "seed")

    env = dict(os.environ)
    env.update({
        "AWS_ACCESS_KEY_ID": "demo", "AWS_SECRET_ACCESS_KEY": "demo", "AWS_REGION": "us-east-1",
        "ACCESSFORGE_STORAGE": "s3", "ACCESSFORGE_S3_BUCKET": BUCKET, "ACCESSFORGE_S3_ENDPOINT": endpoint,
        "ACCESSFORGE_DATA_DIR": str(demo_dir),
    })

    print(f"Starting S3 emulator on {endpoint} …")
    emulator = subprocess.Popen([sys.executable, "-m", "moto.server", "-H", "127.0.0.1", "-p", str(args.s3_port)],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    app = None
    try:
        if not wait_for(endpoint + "/"):
            print("The S3 emulator did not start. Is the port already in use? Try --s3-port 5056.")
            return 1
        s3 = boto3.client("s3", endpoint_url=endpoint, region_name="us-east-1",
                          aws_access_key_id="demo", aws_secret_access_key="demo")
        s3.create_bucket(Bucket=BUCKET)
        s3.put_public_access_block(Bucket=BUCKET, PublicAccessBlockConfiguration={
            "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
        print(f"Created bucket s3://{BUCKET} (Block Public Access ON).")

        # Upload the starting files now, so the bucket is populated before anyone opens the app.
        os.environ.update(env)
        sys.path.insert(0, str(ROOT))
        from core.data_store import DataStore

        _, objects = DataStore().load()
        print(f"Uploaded {len(objects)} starting files to the bucket (encrypted, tagged).")

        print(f"Starting AccessForge on http://localhost:{args.port} (cloud mode) …")
        app = subprocess.Popen([sys.executable, "-m", "streamlit", "run", str(ROOT / "app.py"),
                                "--server.port", str(args.port), "--server.headless", "true"], env=env, cwd=ROOT)
        if wait_for(f"http://localhost:{args.port}/_stcore/health", 60):
            print(f"\n  AccessForge:      http://localhost:{args.port}   (sign in as alice / alice123)")
            print("  Bucket contents:  Administration → Cloud Storage")
            print(f"  S3 emulator:      {endpoint}/moto-api/   (emulator dashboard)\n")
            print("Press Ctrl+C to stop.")
        app.wait()
    except KeyboardInterrupt:
        print("\nStopping …")
    finally:
        for proc in (app, emulator):
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
