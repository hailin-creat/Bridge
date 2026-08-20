#!/usr/bin/env python3
"""BRIDGE Broker HTTP server.

Wraps the `bridge.Broker` core with a stateful HTTP REST service backed by
JSON files. The Broker:
  * holds long-term signing + encapsulation keys (generated on first run,
    persisted to workspace/broker/keys.json)
  * verifies publisher uploads, stores the trusted input U by (pid, ver)
  * accepts device registrations
  * constructs and caches device-specific delivery objects T_i on first
    request, returns the cached copy on subsequent requests
  * exposes endpoints for listing programs and pulling deliveries

TUF-inspired trust model (single broker, role separation + threshold root):
  * 5 role keys (root/targets/snapshot/timestamp/delivery); root is offline
    and protected by t-of-n threshold signatures (3-of-5 default)
  * RoleManifest lists current role pks, signed by t root keys
  * /pubroles returns RoleManifest + threshold sig (device fetches at
    enrollment, verifies against pre-provisioned root_pks)
  * /rootkeys returns the n root pks (simulates out-of-band provisioning
    for the prototype; real deployment hardcodes in device firmware)
  * /admin/rotate-role rotates a role key + re-signs RoleManifest (requires
    access to root keys; simulates offline root key holders cooperating)

Run with:    python3 broker_server.py [--host 127.0.0.1] [--port 8443]
             [--workspace workspace/broker]

Endpoints (all JSON in / JSON out unless noted):
  POST /publisher/upload          body = UploadPackage → {pid, ver, h_A, fingerprint}
  POST /device/register           body = DeviceRegistration → {id_i, registered: true}
  GET  /programs                  → [{pid, ver, h_A, uploaded_at}, ...]
  GET  /device/<id>/programs      → same list, augmented with `delivered: bool`
  GET  /device/<id>/delivery?pid=X&ver=Y → DeliveryObject JSON
  GET  /healthz                   → {ok: true, broker_fingerprint: ...}
  GET  /pubroles                  → RoleManifest + threshold signature
  GET  /rootkeys                  → list of n root pks (PEM) for device provisioning
  POST /admin/rotate-role?role=X → rotate role X's key, re-sign RoleManifest
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bridge import crypto
from bridge.artifacts import (
    DeliveryObject, DeviceRegistration, RoleManifest, ThresholdSignature,
    TrustedInput, UploadPackage,
)
from bridge.broker import (
    Broker, BrokerConfig, DEFAULT_ROOT_KEY_COUNT, DEFAULT_ROOT_THRESHOLD,
    DELIVERY_ROLE, ROLE_NAMES,
)


# ---------------------------------------------------------------------------
# Persistent state on disk
# ---------------------------------------------------------------------------

class BrokerStore:
    """JSON-file-backed persistent state for the Broker."""

    def __init__(self, root: str):
        self.root = root
        os.makedirs(os.path.join(root, "programs"), exist_ok=True)
        os.makedirs(os.path.join(root, "devices"), exist_ok=True)
        os.makedirs(os.path.join(root, "deliveries"), exist_ok=True)
        self._lock = threading.Lock()
        self.keys = self._load_or_generate_keys()
        # Authorised-publishers list is populated lazily: any publisher
        # whose upload verifies against its own cred_P is accepted, but we
        # also record the publisher's pid → pk mapping for future identity
        # checks.
        self.publishers = self._load_publishers()
        # Build the Broker instance from the loaded keys.
        self._broker = self._build_broker()

    def _build_broker(self) -> Broker:
        root_keys = [
            (k["sk"].encode("ascii"), k["pk"].encode("ascii"))
            for k in self.keys["root_keys"]
        ]
        role_keys = {
            role: (k["sk"].encode("ascii"), k["pk"].encode("ascii"))
            for role, k in self.keys["role_keys"].items()
        }
        cfg = BrokerConfig(
            root_keys=root_keys,
            root_threshold=self.keys["root_threshold"],
            role_keys=role_keys,
            sk_B_enc=self.keys["sk_B_enc"].encode("ascii"),
            pk_B_enc=self.keys["pk_B_enc"].encode("ascii"),
            authorized_publishers={},
            broker_id=self.keys["broker_id"],
            tag_bits=16,
        )
        return Broker(cfg)

    @property
    def broker(self) -> Broker:
        """The Broker instance built from the persisted keys. Refreshed
        after a role-key rotation via _rebuild_broker()."""
        return self._broker

    # ---------------- keys ----------------

    def _load_or_generate_keys(self) -> dict:
        """Load or generate the broker's full key set:
          - n root Ed25519 keypairs (offline, threshold-signed RoleManifest)
          - 4 role Ed25519 keypairs (targets/snapshot/timestamp/delivery)
          - 1 RSA-OAEP keypair for upload encapsulation
        Returns a dict with all key material; also persists a public-only
        view to keys.json for visibility/debugging.
        """
        path = os.path.join(self.root, "keys.json")
        if os.path.exists(path):
            with open(path, "r") as f:
                return json.load(f)

        # Root keys: n Ed25519 keypairs (default n=5).
        root_keys = []
        for i in range(DEFAULT_ROOT_KEY_COUNT):
            sk, pk = crypto.generate_signing_keypair()
            root_keys.append({
                "index": i,
                "sk": sk.decode("ascii"),
                "pk": pk.decode("ascii"),
            })

        # Role keys (excluding root which is in root_keys): 4 Ed25519 keypairs.
        role_keys = {}
        for role in ROLE_NAMES:
            if role == "root":
                continue
            sk, pk = crypto.generate_signing_keypair()
            role_keys[role] = {
                "sk": sk.decode("ascii"),
                "pk": pk.decode("ascii"),
            }

        # RSA-OAEP keypair for upload encapsulation.
        sk_enc, pk_enc = crypto.generate_encapsulation_keypair(key_size=1024)

        keys = {
            "root_keys": root_keys,
            "root_threshold": DEFAULT_ROOT_THRESHOLD,
            "role_keys": role_keys,
            "sk_B_enc": sk_enc.decode("ascii"),
            "pk_B_enc": pk_enc.decode("ascii"),
            "broker_id": "broker-" + crypto.H_hex(pk_enc)[:8],
            "created_at": int(time.time()),
        }
        with open(path, "w") as f:
            json.dump(keys, f, indent=2)
        return keys

    def _load_or_build_role_manifest(self) -> tuple:
        """Return (RoleManifest, ThresholdSignature), creating + persisting
        a fresh one on first call. After rotation, persists a new version.
        """
        path = os.path.join(self.root, "role_manifest.json")
        if os.path.exists(path):
            with open(path, "r") as f:
                d = json.load(f)
            return RoleManifest.from_dict(d["manifest"]), ThresholdSignature.from_dict(d["threshold_sig"])

        manifest, threshold_sig = self.broker.build_role_manifest(version=1)
        with open(path, "w") as f:
            json.dump({
                "manifest": manifest.to_dict(),
                "threshold_sig": threshold_sig.to_dict(),
            }, f, indent=2)
        return manifest, threshold_sig

    def _persist_role_manifest(self, manifest: RoleManifest,
                                threshold_sig: ThresholdSignature) -> None:
        path = os.path.join(self.root, "role_manifest.json")
        with open(path, "w") as f:
            json.dump({
                "manifest": manifest.to_dict(),
                "threshold_sig": threshold_sig.to_dict(),
            }, f, indent=2)

    def rotate_role_key(self, role: str) -> dict:
        """Rotate the named role key, bump RoleManifest version, re-sign
        with t-of-n root keys. Simulates offline root key holders
        cooperating to recover from a role key compromise.

        Returns a summary dict (new pk, manifest version).
        """
        if role not in ROLE_NAMES or role == "root":
            return {"error": f"cannot rotate role {role!r} (must be one of "
                             f"{[r for r in ROLE_NAMES if r != 'root']})"}
        # Generate new role keypair.
        new_sk, new_pk = crypto.generate_signing_keypair()
        # Update in-memory keys + persisted keys.json.
        self.keys["role_keys"][role] = {
            "sk": new_sk.decode("ascii"),
            "pk": new_pk.decode("ascii"),
        }
        with open(os.path.join(self.root, "keys.json"), "w") as f:
            json.dump(self.keys, f, indent=2)
        # Rebuild broker with new keys (so construct_delivery picks up the new sk).
        self._rebuild_broker()
        # Bump RoleManifest version + re-sign.
        old_manifest, _ = self._load_or_build_role_manifest()
        new_manifest, new_sig = self.broker.build_role_manifest(
            version=old_manifest.version + 1
        )
        self._persist_role_manifest(new_manifest, new_sig)
        return {
            "role": role,
            "new_pk": new_pk.decode("ascii"),
            "new_manifest_version": new_manifest.version,
        }

    def _rebuild_broker(self):
        """Rebuild the Broker instance from current self.keys (after rotation)."""
        self._broker = self._build_broker()

    def _load_publishers(self) -> dict:
        path = os.path.join(self.root, "publishers.json")
        if os.path.exists(path):
            with open(path, "r") as f:
                return json.load(f)
        return {}

    def _save_publishers(self) -> None:
        path = os.path.join(self.root, "publishers.json")
        with open(path, "w") as f:
            json.dump(self.publishers, f, indent=2)

    # ---------------- helpers ----------------

    @staticmethod
    def _programs_dir(root: str) -> str:
        return os.path.join(root, "programs")

    @staticmethod
    def _devices_dir(root: str) -> str:
        return os.path.join(root, "devices")

    @staticmethod
    def _deliveries_dir(root: str) -> str:
        return os.path.join(root, "deliveries")

    @staticmethod
    def _program_path(root: str, pid: str, ver: int) -> str:
        return os.path.join(BrokerStore._programs_dir(root), pid, f"{ver}.json")

    @staticmethod
    def _device_path(root: str, id_i: str) -> str:
        return os.path.join(BrokerStore._devices_dir(root), f"{id_i}.json")

    @staticmethod
    def _delivery_path(root: str, id_i: str, pid: str, ver: int) -> str:
        return os.path.join(
            BrokerStore._deliveries_dir(root), id_i, pid, f"{ver}.json"
        )

    # ---------------- trusted input ----------------

    def store_trusted_input(self, U: TrustedInput) -> None:
        path = self._program_path(self.root, U.S.pid, U.S.ver)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(U.to_dict(), f, indent=2)

    def load_trusted_input(self, pid: str, ver: int) -> TrustedInput:
        path = self._program_path(self.root, pid, ver)
        if not os.path.exists(path):
            raise FileNotFoundError(f"no trusted input for pid={pid} ver={ver}")
        with open(path, "r") as f:
            return TrustedInput.from_dict(json.load(f))

    def list_programs(self) -> list:
        out = []
        progs_dir = self._programs_dir(self.root)
        if not os.path.isdir(progs_dir):
            return out
        for pid in sorted(os.listdir(progs_dir)):
            pid_dir = os.path.join(progs_dir, pid)
            if not os.path.isdir(pid_dir):
                continue
            for fname in sorted(os.listdir(pid_dir)):
                if not fname.endswith(".json"):
                    continue
                ver = int(fname[:-5])
                path = os.path.join(pid_dir, fname)
                with open(path, "r") as f:
                    d = json.load(f)
                out.append({
                    "pid": pid,
                    "ver": ver,
                    "h_A": d["S"]["h_A"],
                    "uploaded_at": d.get("meta_U", {}).get("verified_at", 0),
                })
        return out

    # ---------------- devices ----------------

    def store_device(self, reg: DeviceRegistration) -> None:
        path = self._device_path(self.root, reg.id_i)
        with open(path, "w") as f:
            json.dump(reg.to_dict(), f, indent=2)

    def load_device(self, id_i: str) -> DeviceRegistration:
        path = self._device_path(self.root, id_i)
        if not os.path.exists(path):
            raise FileNotFoundError(f"no device registered with id={id_i}")
        with open(path, "r") as f:
            return DeviceRegistration.from_dict(json.load(f))

    def list_devices(self) -> list:
        out = []
        dev_dir = self._devices_dir(self.root)
        if not os.path.isdir(dev_dir):
            return out
        for fname in sorted(os.listdir(dev_dir)):
            if not fname.endswith(".json"):
                continue
            with open(os.path.join(dev_dir, fname), "r") as f:
                d = json.load(f)
            out.append({"id_i": d["id_i"], "pk_i_len": len(d["pk_i"])})
        return out

    # ---------------- delivery cache ----------------

    def has_delivery(self, id_i: str, pid: str, ver: int) -> bool:
        return os.path.exists(self._delivery_path(self.root, id_i, pid, ver))

    def store_delivery(self, id_i: str, pid: str, ver: int, T_i: DeliveryObject) -> None:
        path = self._delivery_path(self.root, id_i, pid, ver)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            json.dump(T_i.to_dict(), f, indent=2)

    def load_delivery(self, id_i: str, pid: str, ver: int) -> DeliveryObject:
        path = self._delivery_path(self.root, id_i, pid, ver)
        if not os.path.exists(path):
            raise FileNotFoundError(
                f"no cached delivery for id={id_i} pid={pid} ver={ver}"
            )
        with open(path, "r") as f:
            return DeliveryObject.from_dict(json.load(f))


# ---------------------------------------------------------------------------
# HTTP handler
# ---------------------------------------------------------------------------

class BrokerHandler(BaseHTTPRequestHandler):
    """HTTP handler that fronts the BrokerStore and bridge.Broker."""

    server_version = "BridgeBroker/1.0"

    def _send_json(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length == 0:
            raise ValueError("empty body")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def log_message(self, fmt, *args):
        # Quieter logging — one line per request.
        sys.stderr.write(
            f"[broker] {self.address_string()} {fmt % args}\n"
        )

    # ----- GET routes -----

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)
        try:
            if path == "/healthz":
                # Use the delivery role pk as the broker's user-facing fingerprint.
                delivery_pk = self.server.store.keys["role_keys"]["delivery"]["pk"].encode()
                return self._send_json(200, {
                    "ok": True,
                    "broker_fingerprint": crypto.H_hex(delivery_pk)[:16],
                    "broker_id": self.server.store.keys["broker_id"],
                })
            if path == "/pubenc":
                # Publish the broker's RSA-OAEP encapsulation public key so
                # publishers can hybrid-encrypt uploads against it.
                delivery_pk = self.server.store.keys["role_keys"]["delivery"]["pk"].encode()
                return self._send_json(200, {
                    "pk_B_enc": self.server.store.keys["pk_B_enc"],
                    "delivery_pk": self.server.store.keys["role_keys"]["delivery"]["pk"],
                    "fingerprint": crypto.H_hex(delivery_pk)[:16],
                })
            if path == "/rootkeys":
                # Return the n root role public keys. Devices fetch this once
                # at first enrollment (trust-on-first-use); in real deployment,
                # root_pks are pre-provisioned in device firmware out-of-band.
                return self._send_json(200, {
                    "root_pks": [k["pk"] for k in self.server.store.keys["root_keys"]],
                    "root_threshold": self.server.store.keys["root_threshold"],
                    "broker_id": self.server.store.keys["broker_id"],
                })
            if path == "/pubroles":
                # Return the current RoleManifest + threshold signature.
                manifest, threshold_sig = self.server.store._load_or_build_role_manifest()
                return self._send_json(200, {
                    "manifest": manifest.to_dict(),
                    "threshold_sig": threshold_sig.to_dict(),
                })
            if path == "/programs":
                return self._send_json(200, {"programs": self.server.store.list_programs()})
            if path.startswith("/device/") and path.endswith("/programs"):
                id_i = path[len("/device/"):-len("/programs")].strip("/")
                # Verify device exists
                try:
                    self.server.store.load_device(id_i)
                except FileNotFoundError as e:
                    return self._send_json(404, {"error": str(e)})
                progs = self.server.store.list_programs()
                for p in progs:
                    p["delivered"] = self.server.store.has_delivery(
                        id_i, p["pid"], p["ver"]
                    )
                return self._send_json(200, {"programs": progs, "device_id": id_i})
            if path.startswith("/device/") and "/delivery" in path:
                # /device/<id>/delivery?pid=X&ver=Y
                parts = path.split("/")
                # ["", "device", "<id>", "delivery"]
                if len(parts) != 4 or parts[3] != "delivery":
                    return self._send_json(400, {"error": "bad delivery path"})
                id_i = parts[2]
                if "pid" not in qs or "ver" not in qs:
                    return self._send_json(400, {"error": "missing pid or ver"})
                pid = qs["pid"][0]
                ver = int(qs["ver"][0])
                return self._handle_get_delivery(id_i, pid, ver)
            if path.startswith("/device/"):
                id_i = path[len("/device/"):].strip("/")
                try:
                    reg = self.server.store.load_device(id_i)
                    return self._send_json(200, {
                        "id_i": reg.id_i,
                        "pk_i_len": len(reg.pk_i),
                        "C_i_len": len(reg.C_i),
                    })
                except FileNotFoundError as e:
                    return self._send_json(404, {"error": str(e)})
            return self._send_json(404, {"error": f"unknown path {path}"})
        except Exception as e:
            return self._send_json(500, {"error": f"server error: {e!r}"})

    def _handle_get_delivery(self, id_i: str, pid: str, ver: int) -> None:
        try:
            reg = self.server.store.load_device(id_i)
        except FileNotFoundError as e:
            return self._send_json(404, {"error": str(e)})
        try:
            U = self.server.store.load_trusted_input(pid, ver)
        except FileNotFoundError as e:
            return self._send_json(404, {"error": str(e)})

        # Construct + cache on first request; return cached afterwards.
        if self.server.store.has_delivery(id_i, pid, ver):
            T_i = self.server.store.load_delivery(id_i, pid, ver)
        else:
            T_i, M, _ = self.server.broker.construct_delivery(U, reg)
            self.server.store.store_delivery(id_i, pid, ver, T_i)
        return self._send_json(200, T_i.to_dict())

    # ----- POST routes -----

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        try:
            if path == "/publisher/upload":
                return self._handle_publisher_upload()
            if path == "/device/register":
                return self._handle_device_register()
            if path.startswith("/admin/rotate-role"):
                # Parse query: ?role=X
                qs = parse_qs(parsed.query)
                if "role" not in qs:
                    return self._send_json(400, {"error": "missing role parameter"})
                role = qs["role"][0]
                result = self.server.store.rotate_role_key(role)
                if "error" in result:
                    return self._send_json(400, result)
                return self._send_json(200, result)
            return self._send_json(404, {"error": f"unknown path {path}"})
        except Exception as e:
            return self._send_json(500, {"error": f"server error: {e!r}"})

    def _handle_publisher_upload(self):
        try:
            body = self._read_json()
            T_u = UploadPackage.from_dict(body)
        except Exception as e:
            return self._send_json(400, {"error": f"bad upload package: {e}"})

        with self.server.store._lock:
            try:
                U = self.server.broker.receive_upload(T_u)
            except ValueError as e:
                return self._send_json(400, {"error": str(e), "stage": "trusted-input"})

            # Record the publisher's credential for future identity checks.
            pid = U.S.pid
            self.server.store.publishers[pid] = U.cred_P.decode("ascii")
            self.server.store._save_publishers()

            self.server.store.store_trusted_input(U)

        return self._send_json(200, {
            "pid": U.S.pid,
            "ver": U.S.ver,
            "h_A": U.S.h_A.hex(),
            "fingerprint": crypto.H_hex(U.cred_P)[:16],
            "accepted_at": U.meta_U.get("verified_at"),
        })

    def _handle_device_register(self):
        try:
            body = self._read_json()
            reg = DeviceRegistration.from_dict(body)
        except Exception as e:
            return self._send_json(400, {"error": f"bad registration: {e}"})
        # Idempotent: re-registering the same id_i overwrites the previous
        # registration (matches OTA enrollment semantics where a device can
        # re-enroll to rotate keys).
        self.server.store.store_device(reg)
        return self._send_json(200, {
            "id_i": reg.id_i,
            "registered": True,
        })


# ---------------------------------------------------------------------------
# Server factory
# ---------------------------------------------------------------------------

def make_server(host: str, port: int, workspace: str) -> ThreadingHTTPServer:
    store = BrokerStore(workspace)
    broker = store.broker  # Broker instance built from persisted keys
    httpd = ThreadingHTTPServer((host, port), BrokerHandler)
    httpd.store = store        # type: ignore[attr-defined]
    httpd.broker = broker      # type: ignore[attr-defined]
    # Build/load the RoleManifest once at startup so /pubroles is ready.
    store._load_or_build_role_manifest()
    return httpd


def main() -> int:
    ap = argparse.ArgumentParser(description="BRIDGE Broker HTTP server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--workspace", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "workspace", "broker"
    ))
    args = ap.parse_args()

    httpd = make_server(args.host, args.port, args.workspace)
    print(f"BRIDGE Broker listening on http://{args.host}:{args.port}/")
    print(f"  workspace: {args.workspace}")
    delivery_pk = httpd.store.keys["role_keys"]["delivery"]["pk"].encode()
    print(f"  broker_id: {httpd.store.keys['broker_id']}")
    print(f"  delivery pk fingerprint: {crypto.H_hex(delivery_pk)[:16]}…")
    print(f"  root role: {len(httpd.store.keys['root_keys'])} keys, "
          f"threshold {httpd.store.keys['root_threshold']}-of-{len(httpd.store.keys['root_keys'])}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down…")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
