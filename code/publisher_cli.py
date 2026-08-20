#!/usr/bin/env python3
"""BRIDGE Publisher CLI.

Signs a program artifact and uploads it to the Broker server via HTTP.

State:
  * Publisher signing keypair persisted to workspace/publisher/keys.json
    (Ed25519). Generated on first use. The public key (cred_P) is sent with
    every upload as part of U_0.
  * The broker's RSA-OAEP encapsulation public key (pk_B_enc) is fetched
    from the broker on first upload and cached locally.

Usage:
  # First-time setup (generate publisher keys, fetch broker pubenc key):
  python3 publisher_cli.py init --broker http://127.0.0.1:8443 --pid hello-prog

  # Sign + upload an ELF:
  python3 publisher_cli.py upload --broker http://127.0.0.1:8443 \\
      --pid hello-prog --ver 1 --elf /tmp/hello
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bridge import crypto
from bridge.artifacts import UploadPackage
from bridge.publisher import Publisher, PublisherConfig


# ---------------------------------------------------------------------------
# Local state
# ---------------------------------------------------------------------------

class PublisherState:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(self.root, exist_ok=True)
        self.keys_path = os.path.join(self.root, "keys.json")
        self.broker_pk_path = os.path.join(self.root, "broker_pk_enc.pem")

    def load_or_generate_keys(self, pid: str) -> dict:
        if os.path.exists(self.keys_path):
            with open(self.keys_path, "r") as f:
                keys = json.load(f)
            if pid not in keys.get("publishers", {}):
                sk, pk = crypto.generate_signing_keypair()
                keys.setdefault("publishers", {})[pid] = {
                    "sk_P": sk.decode("ascii"),
                    "cred_P": pk.decode("ascii"),
                }
                with open(self.keys_path, "w") as f:
                    json.dump(keys, f, indent=2)
        else:
            sk, pk = crypto.generate_signing_keypair()
            keys = {
                "publishers": {
                    pid: {
                        "sk_P": sk.decode("ascii"),
                        "cred_P": pk.decode("ascii"),
                    }
                },
            }
            with open(self.keys_path, "w") as f:
                json.dump(keys, f, indent=2)
        return keys

    def load_publisher(self, pid: str) -> tuple:
        if not os.path.exists(self.keys_path):
            raise FileNotFoundError(
                "publisher keys not initialized — run `init` first"
            )
        with open(self.keys_path, "r") as f:
            keys = json.load(f)
        if pid not in keys.get("publishers", {}):
            raise KeyError(
                f"no keypair for pid={pid!r} — run `init --pid {pid}` first"
            )
        entry = keys["publishers"][pid]
        return entry["sk_P"].encode("ascii"), entry["cred_P"].encode("ascii")

    def load_broker_pk(self) -> bytes:
        if not os.path.exists(self.broker_pk_path):
            raise FileNotFoundError(
                "broker public encapsulation key not cached — run `init` first"
            )
        with open(self.broker_pk_path, "rb") as f:
            return f.read()

    def save_broker_pk(self, pk: bytes) -> None:
        with open(self.broker_pk_path, "wb") as f:
            f.write(pk)


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def http_get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=30) as r:
        return r.read()


def http_get_json(url: str) -> dict:
    return json.loads(http_get(url).decode("utf-8"))


def http_post_json(url: str, body: dict) -> dict:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


def fetch_broker_pk_enc(broker_url: str) -> bytes:
    """Fetch the broker's RSA-OAEP public key.

    The broker exposes its public key via /pubenc (PEM-encoded).
    """
    url = broker_url.rstrip("/") + "/pubenc"
    raw = http_get(url)
    # Response is the PEM body, possibly wrapped in JSON.
    try:
        parsed = json.loads(raw.decode("utf-8"))
        if isinstance(parsed, dict) and "pk_B_enc" in parsed:
            return parsed["pk_B_enc"].encode("ascii")
    except json.JSONDecodeError:
        pass
    # Treat as raw PEM.
    return raw


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_init(args) -> int:
    state = PublisherState(args.workspace)
    state.load_or_generate_keys(args.pid)
    print(f"publisher keypair for pid={args.pid!r} ready at {state.keys_path}")

    # Fetch and cache broker's encapsulation public key.
    broker_pk = fetch_broker_pk_enc(args.broker)
    state.save_broker_pk(broker_pk)
    print(f"broker encapsulation public key cached at {state.broker_pk_path}")
    print(f"  fingerprint: {crypto.H_hex(broker_pk)[:16]}…")
    return 0


def cmd_upload(args) -> int:
    state = PublisherState(args.workspace)
    elf_path = args.elf
    if not os.path.exists(elf_path):
        print(f"ELF not found: {elf_path}", file=sys.stderr)
        print("Build an ARM test program first: bash build_arm_program.sh <input.c> <output>",
              file=sys.stderr)
        return 2
    with open(elf_path, "rb") as f:
        A = f.read()
    print(f"loaded artifact A ({len(A)} bytes) from {elf_path}")

    sk_P, cred_P = state.load_publisher(args.pid)
    pk_B_enc = state.load_broker_pk()

    pub = Publisher(PublisherConfig(pid=args.pid, ver=args.ver, sk_P=sk_P, cred_P=cred_P))
    T_u = pub.upload(A, pk_B_enc)
    print(f"signed and hybrid-encrypted upload package ready")

    url = args.broker.rstrip("/") + "/publisher/upload"
    try:
        resp = http_post_json(url, T_u.to_dict())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        print(f"upload failed ({e.code}): {body}", file=sys.stderr)
        return 1
    if "error" in resp:
        print(f"broker rejected upload: {resp['error']}", file=sys.stderr)
        return 1
    print(f"broker accepted upload:")
    print(f"  pid         = {resp['pid']}")
    print(f"  ver         = {resp['ver']}")
    print(f"  h_A         = {resp['h_A']}")
    print(f"  fingerprint = {resp['fingerprint']}")
    print(f"  accepted_at = {resp['accepted_at']}")
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="BRIDGE Publisher CLI")
    ap.add_argument("--workspace", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "workspace", "publisher"
    ))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="generate publisher keypair + cache broker pubenc key")
    p_init.add_argument("--broker", required=True, help="broker base URL, e.g. http://127.0.0.1:8443")
    p_init.add_argument("--pid", required=True, help="publisher identifier")
    p_init.set_defaults(func=cmd_init)

    p_up = sub.add_parser("upload", help="sign and upload an ELF artifact")
    p_up.add_argument("--broker", required=True)
    p_up.add_argument("--pid", required=True)
    p_up.add_argument("--ver", type=int, required=True)
    p_up.add_argument("--elf", default="/tmp/bridge_arm_cfi",
                      help="path to ARM ELF artifact (build with build_arm_program.sh)")
    p_up.set_defaults(func=cmd_upload)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
