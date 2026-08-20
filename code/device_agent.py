#!/usr/bin/env python3
"""BRIDGE Device Agent.

A CLI front-end for the Device entity. Subcommands model the manual-trigger
OTA workflow:

  enroll          Generate device state (PUF challenge + fuzzy extractor
                  helper + sealed RSA private key) and register with the
                  broker server.
  list            Ask the broker which programs/versions are available.
  pull PID VER    Download the device-specific delivery object T_i to
                  incoming/.
  accept PID VER Recover K_root, decrypt the bundle, run unified acceptance,
                  persist accepted P† / L_i / sealed K_rt for later runs.
  run PID VER...  Re-derive SK_i from the PUF, unseal K_rt, and launch the
                  recovered program under QEMU with the BRIDGE instrumented runtime.
  status         Show device id, last accepted version, accepted programs.

State layout (under --workspace):
  state.json              DeviceState (st_i): id_i, C_i, h_i, s_i, pk_i, last_ver
  incoming/<pid>-<ver>.json    Downloaded DeliveryObject T_i
  accepted/<pid>/<ver>/
    P_dagger               The recovered executable bytes (also runnable file)
    L_i.json               Accepted runtime ledger
    K_rt_sealed            K_rt encrypted under SK_i (PUF-recoverable)
    manifest.json          The accepted manifest M, for reference
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import time
import urllib.request
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from bridge import crypto
from bridge.artifacts import (
    DeliveryObject, DeviceState, RoleManifest, RuntimeMaterial,
    ThresholdSignature,
)
from bridge.device import Device, DeviceConfig


# ---------------------------------------------------------------------------
# Local state I/O
# ---------------------------------------------------------------------------

class DeviceWorkspace:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(os.path.join(root, "incoming"), exist_ok=True)
        os.makedirs(os.path.join(root, "accepted"), exist_ok=True)

    @property
    def state_path(self) -> str:
        return os.path.join(self.root, "state.json")

    @property
    def root_pks_path(self) -> str:
        return os.path.join(self.root, "root_pks.json")

    @property
    def role_manifest_path(self) -> str:
        return os.path.join(self.root, "role_manifest.json")

    def load_state(self) -> DeviceState:
        if not os.path.exists(self.state_path):
            raise FileNotFoundError(
                "no device state — run `enroll` first"
            )
        with open(self.state_path, "r") as f:
            return DeviceState.from_dict(json.load(f))

    def save_state(self, st: DeviceState) -> None:
        with open(self.state_path, "w") as f:
            json.dump(st.to_dict(), f, indent=2)

    def save_root_pks(self, root_pks: list, threshold: int, broker_id: str) -> None:
        with open(self.root_pks_path, "w") as f:
            json.dump({
                "root_pks": [pk.decode("ascii") for pk in root_pks],
                "root_threshold": threshold,
                "broker_id": broker_id,
            }, f, indent=2)

    def load_root_pks(self) -> Tuple[List[bytes], int, str]:
        if not os.path.exists(self.root_pks_path):
            raise FileNotFoundError(
                "root_pks not cached — run `enroll` first (or this is a "
                "first-time device that hasn't fetched /rootkeys yet)"
            )
        with open(self.root_pks_path, "r") as f:
            d = json.load(f)
        return (
            [pk.encode("ascii") for pk in d["root_pks"]],
            int(d["root_threshold"]),
            d.get("broker_id", "broker-default"),
        )

    def save_role_manifest(self, manifest: RoleManifest,
                            threshold_sig: ThresholdSignature) -> None:
        with open(self.role_manifest_path, "w") as f:
            json.dump({
                "manifest": manifest.to_dict(),
                "threshold_sig": threshold_sig.to_dict(),
            }, f, indent=2)

    def load_role_manifest(self) -> Tuple[RoleManifest, ThresholdSignature]:
        if not os.path.exists(self.role_manifest_path):
            raise FileNotFoundError(
                "role manifest not cached — run `enroll` first"
            )
        with open(self.role_manifest_path, "r") as f:
            d = json.load(f)
        return (
            RoleManifest.from_dict(d["manifest"]),
            ThresholdSignature.from_dict(d["threshold_sig"]),
        )

    def incoming_path(self, pid: str, ver: int) -> str:
        return os.path.join(self.root, "incoming", f"{pid}-{ver}.json")

    def accepted_dir(self, pid: str, ver: int) -> str:
        path = os.path.join(self.root, "accepted", pid, str(ver))
        os.makedirs(path, exist_ok=True)
        return path


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def http_get_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=30) as r:
        return json.loads(r.read().decode("utf-8"))


def http_post_json(url: str, body: dict) -> dict:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Sealed K_rt: encrypt K_rt under SK_i (which is PUF-recoverable)
# ---------------------------------------------------------------------------

def seal_krt(K_rt: bytes, SK_i: bytes, id_i: str) -> bytes:
    """Seal K_rt under SK_i so it can only be unsealed by the same device."""
    nonce = crypto.random_nonce()
    aad = b"BRIDGE-sealed-Krt|" + id_i.encode()
    ct = crypto.sym_encrypt(SK_i, nonce, K_rt, aad)
    return json.dumps({
        "ct": base64.b64encode(ct).decode(),
        "nonce": base64.b64encode(nonce).decode(),
        "aad": base64.b64encode(aad).decode(),
    }).encode("utf-8")


def unseal_krt(sealed: bytes, SK_i: bytes) -> bytes:
    d = json.loads(sealed.decode("utf-8"))
    ct = base64.b64decode(d["ct"])
    nonce = base64.b64decode(d["nonce"])
    aad = base64.b64decode(d["aad"])
    return crypto.sym_decrypt(SK_i, nonce, ct, aad)


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------

def cmd_enroll(args) -> int:
    ws = DeviceWorkspace(args.workspace)
    if os.path.exists(ws.state_path) and not args.force:
        print(f"device state already exists at {ws.state_path}", file=sys.stderr)
        print("use --force to re-enroll (rotates device keys)", file=sys.stderr)
        return 1

    # Step 1: fetch the broker's root role public keys (trust-on-first-use).
    # In real deployment, root_pks are pre-provisioned in device firmware
    # out-of-band; for the prototype, the device fetches them from /rootkeys
    # on first enrollment and caches them. Subsequent enrollments verify
    # the broker's root_pks match the cached ones (root key pinning).
    try:
        root_info = http_get_json(args.broker.rstrip("/") + "/rootkeys")
    except Exception as e:
        print(f"could not reach broker at {args.broker}: {e}", file=sys.stderr)
        return 2
    broker_root_pks = [pk.encode("ascii") for pk in root_info["root_pks"]]
    broker_threshold = int(root_info["root_threshold"])
    broker_id = root_info["broker_id"]

    if os.path.exists(ws.root_pks_path):
        # Verify the broker's root_pks match the cached ones (root pinning).
        cached_pks, cached_t, cached_bid = ws.load_root_pks()
        if cached_pks != broker_root_pks:
            print(f"broker root_pks changed since last enrollment — possible "
                  f"MITM or broker compromise. Refusing to update.", file=sys.stderr)
            return 1
        if cached_t != broker_threshold:
            print(f"broker root_threshold changed since last enrollment.", file=sys.stderr)
            return 1
        print(f"verified cached root_pks ({len(cached_pks)} keys, threshold {cached_t}) "
              f"match broker")
    else:
        ws.save_root_pks(broker_root_pks, broker_threshold, broker_id)
        print(f"cached root_pks (trust-on-first-use): {len(broker_root_pks)} keys, "
              f"threshold {broker_threshold}, broker_id={broker_id}")

    # Step 2: fetch the broker's RoleManifest + threshold sig, verify it.
    try:
        roles_resp = http_get_json(args.broker.rstrip("/") + "/pubroles")
    except Exception as e:
        print(f"could not fetch /pubroles: {e}", file=sys.stderr)
        return 2
    manifest = RoleManifest.from_dict(roles_resp["manifest"])
    threshold_sig = ThresholdSignature.from_dict(roles_resp["threshold_sig"])

    # Build a temporary Device with the root_pks to verify the manifest.
    verify_device = Device(DeviceConfig(
        id_i=args.id, root_pks=broker_root_pks,
        root_threshold=broker_threshold, puf_noise_rate=args.puf_noise,
    ))
    if not verify_device.verify_role_manifest(manifest, threshold_sig):
        print(f"RoleManifest threshold verification failed — broker's root "
              f"signature has fewer than {broker_threshold} valid signatures",
              file=sys.stderr)
        return 1
    ws.save_role_manifest(manifest, threshold_sig)
    delivery_pk = manifest.role_keys["delivery"]
    print(f"cached RoleManifest v{manifest.version} "
          f"(delivery pk fingerprint {crypto.H_hex(delivery_pk)[:16]}…)")

    # Step 3: build the Device and enroll (PUF + fuzzy extractor + RSA keypair).
    device = Device(DeviceConfig(
        id_i=args.id,
        root_pks=broker_root_pks,
        root_threshold=broker_threshold,
        puf_noise_rate=args.puf_noise,
        cached_role_manifest=manifest,
    ))
    reg, st = device.enroll()

    # Step 4: register with the broker (POST /device/register).
    url = args.broker.rstrip("/") + "/device/register"
    try:
        resp = http_post_json(url, reg.to_dict())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        print(f"broker rejected registration ({e.code}): {body}", file=sys.stderr)
        return 1
    if "error" in resp:
        print(f"broker rejected registration: {resp['error']}", file=sys.stderr)
        return 1

    # Persist device state.
    ws.save_state(st)
    print(f"device enrolled:")
    print(f"  id_i        = {reg.id_i}")
    print(f"  pk_i (RSA)  = {len(reg.pk_i)} B")
    print(f"  C_i         = {len(reg.C_i)} B (PUF challenge)")
    print(f"  state.json  = {ws.state_path}")
    return 0


def cmd_list(args) -> int:
    ws = DeviceWorkspace(args.workspace)
    st = ws.load_state()
    url = args.broker.rstrip("/") + f"/device/{st.id_i}/programs"
    try:
        resp = http_get_json(url)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        print(f"list failed ({e.code}): {body}", file=sys.stderr)
        return 1
    progs = resp.get("programs", [])
    if not progs:
        print("(no programs available)")
        return 0
    print(f"{'pid':<24} {'ver':<6} {'h_A':<16} {'delivered':<10}")
    print("-" * 64)
    for p in progs:
        h_a = p.get("h_A", "")
        try:
            h_short = base64.b64decode(h_a).hex()[:16]
        except Exception:
            h_short = h_a[:16]
        delivered = "yes" if p.get("delivered") else "no"
        print(f"{p['pid']:<24} {p['ver']:<6} {h_short:<16} {delivered:<10}")
    return 0


def cmd_pull(args) -> int:
    ws = DeviceWorkspace(args.workspace)
    st = ws.load_state()
    url = (
        args.broker.rstrip("/")
        + f"/device/{st.id_i}/delivery?pid={args.pid}&ver={args.ver}"
    )
    try:
        resp = http_get_json(url)
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace")
        print(f"pull failed ({e.code}): {body}", file=sys.stderr)
        return 1
    if "error" in resp:
        print(f"broker refused delivery: {resp['error']}", file=sys.stderr)
        return 1

    T_i = DeliveryObject.from_dict(resp)
    path = ws.incoming_path(args.pid, args.ver)
    with open(path, "w") as f:
        json.dump(T_i.to_dict(), f, indent=2)
    print(f"delivery pulled to {path}")
    print(f"  E_i = {len(T_i.E_i)} B   W_i = {len(T_i.W_i)} B   header = {T_i.header}")
    return 0


def cmd_accept(args) -> int:
    ws = DeviceWorkspace(args.workspace)
    st = ws.load_state()
    root_pks, root_threshold, broker_id = ws.load_root_pks()
    manifest, threshold_sig = ws.load_role_manifest()

    # Load the pulled T_i.
    path = ws.incoming_path(args.pid, args.ver)
    if not os.path.exists(path):
        print(f"no pulled delivery at {path} — run `pull {args.pid} {args.ver}` first",
              file=sys.stderr)
        return 1
    with open(path, "r") as f:
        T_i = DeliveryObject.from_dict(json.load(f))

    # Rebuild the Device (in-memory) from persisted state and run acceptance.
    device = Device(DeviceConfig(
        id_i=st.id_i,
        root_pks=root_pks,
        root_threshold=root_threshold,
        puf_noise_rate=args.puf_noise,
        cached_role_manifest=manifest,
    ))
    device.state = st
    try:
        acc = device.recover_and_accept(T_i)
    except ValueError as e:
        print(f"acceptance FAILED: {e}", file=sys.stderr)
        return 1
    # Persist the updated last_ver.
    ws.save_state(device.state)

    # Recover K_rt (we need K_root for that — re-derive it from sk_i + E_i).
    sk_i = device.sk_i  # cached by recover_local_secret
    if sk_i is None:
        device.recover_local_secret()
        sk_i = device.sk_i
    K_root = crypto.decapsulate(sk_i, T_i.E_i)
    K_rt = crypto.kdf(
        K_root,
        b"runtime|" + st.id_i.encode()
        + b"|" + args.pid.encode()
        + b"|" + str(args.ver).encode(),
    )

    # Recover SK_i so we can seal K_rt under it.
    R_i_prime = device.puf(st.C_i, length=device.cfg.puf_response_len)
    SK_i = device.fe.rep(R_i_prime, st.h_i)

    # Detect architecture of the accepted payload.
    from bridge.arch import detect_arch
    arch = detect_arch(acc.P_dagger)

    # Persist accepted artifacts.
    out_dir = ws.accepted_dir(args.pid, args.ver)
    p_path = os.path.join(out_dir, "P_dagger")
    with open(p_path, "wb") as f:
        f.write(acc.P_dagger)
    os.chmod(p_path, 0o755)
    with open(os.path.join(out_dir, "L_i.json"), "w") as f:
        json.dump(acc.L_i.to_dict(), f, indent=2)
    with open(os.path.join(out_dir, "K_rt_sealed"), "wb") as f:
        f.write(seal_krt(K_rt, SK_i, st.id_i))
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump(acc.M.to_dict(), f, indent=2)

    # For ARM binaries, also serialize the binary ledger that the runtime loads.
    if arch != "arm":
        print(f"unsupported architecture '{arch}' — only ARM is supported",
              file=sys.stderr)
        return 1

    from bridge.arm_runtime import serialize_binary_ledger
    bin_ledger_path = os.path.join(out_dir, "ledger.bin")
    with open(bin_ledger_path, "wb") as f:
        f.write(serialize_binary_ledger(acc.L_i))
    print(f"accepted (P†, L_i) for {args.pid} v{args.ver}  [ARM/QEMU mode]")
    print(f"  P† size        = {len(acc.P_dagger)} B")
    print(f"  L_i entries    = {len(acc.L_i.entries)} (per-BB)")
    print(f"  L_i text range = [{acc.L_i.text_start:#x}, {acc.L_i.text_start + acc.L_i.text_size:#x})")
    print(f"  L_i tag_bits   = {acc.L_i.tag_bits}")
    print(f"  K_rt sealed    = under SK_i (PUF-recoverable)")
    print(f"  binary ledger  = {bin_ledger_path} ({os.path.getsize(bin_ledger_path)} B)")
    print(f"  accepted at    = {out_dir}")
    return 0


def cmd_run(args) -> int:
    ws = DeviceWorkspace(args.workspace)
    st = ws.load_state()
    root_pks, root_threshold, broker_id = ws.load_root_pks()

    out_dir = ws.accepted_dir(args.pid, args.ver)
    p_path = os.path.join(out_dir, "P_dagger")
    l_path = os.path.join(out_dir, "L_i.json")
    krt_path = os.path.join(out_dir, "K_rt_sealed")
    for p in (p_path, l_path, krt_path):
        if not os.path.exists(p):
            print(f"missing {p} — run `accept {args.pid} {args.ver}` first",
                  file=sys.stderr)
            return 1

    with open(p_path, "rb") as f:
        P_dagger = f.read()
    with open(l_path, "r") as f:
        L_i = RuntimeMaterial.from_dict(json.load(f))
    with open(krt_path, "rb") as f:
        sealed_krt = f.read()

    # Detect architecture to pick the run strategy.
    from bridge.arch import detect_arch
    arch = detect_arch(P_dagger)

    # Re-derive SK_i from PUF + helper, then unseal K_rt.
    device = Device(DeviceConfig(
        id_i=st.id_i,
        root_pks=root_pks,
        root_threshold=root_threshold,
        puf_noise_rate=args.puf_noise,
    ))
    device.state = st
    R_i_prime = device.puf(st.C_i, length=device.cfg.puf_response_len)
    SK_i = device.fe.rep(R_i_prime, st.h_i)
    try:
        K_rt = unseal_krt(sealed_krt, SK_i)
    except Exception as e:
        print(f"K_rt unseal failed: {e} (G2: device-bound recoverability)",
              file=sys.stderr)
        return 1

    if arch != "arm":
        print(f"unsupported architecture '{arch}' — only ARM is supported",
              file=sys.stderr)
        return 1
    return _run_arm(args, P_dagger, L_i, K_rt, out_dir)


def _run_arm(args, P_dagger: bytes, L_i: RuntimeMaterial, K_rt: bytes,
             out_dir: str) -> int:
    """Launch the ARM binary under qemu-aarch64-static with the instrumented runtime."""
    bin_ledger = os.path.join(out_dir, "ledger.bin")
    if not os.path.exists(bin_ledger):
        print(f"missing {bin_ledger} — ARM mode requires the binary ledger "
              f"produced at `accept` time", file=sys.stderr)
        return 1

    # P_dagger contains null bytes (it's an ELF binary); can't pass as argv.
    # Write to a temp executable file and pass its path to qemu.
    import tempfile, subprocess
    with tempfile.NamedTemporaryFile(prefix="bridge-arm-run-", suffix=".elf",
                                     delete=False) as f:
        f.write(P_dagger)
        exe_path = f.name
    os.chmod(exe_path, 0o755)

    print(f"launching {args.pid} v{args.ver} under qemu-arm (instrumented runtime)…")
    print(f"  P† = {len(P_dagger)} B   L_i entries = {len(L_i.entries)}   "
          f"tag_bits = {L_i.tag_bits}")
    if args.program_args:
        print(f"  program args: {args.program_args}")
    print("--- program output below ---")

    env = os.environ.copy()
    env["BRIDGE_LEDGER"] = bin_ledger
    env["BRIDGE_K_RT"] = K_rt.hex()
    qemu = "/usr/bin/qemu-aarch64-static"
    sysroot = "/usr/aarch64-linux-gnu"
    cmd = [qemu, "-L", sysroot, exe_path] + args.program_args
    try:
        r = subprocess.run(cmd, env=env, timeout=60)
    except subprocess.TimeoutExpired:
        os.unlink(exe_path)
        print("--- validator summary ---", file=sys.stderr)
        print("  status               = timeout")
        return 2
    finally:
        try:
            os.unlink(exe_path)
        except OSError:
            pass

    print("--- validator summary ---")
    if r.returncode == 0:
        print(f"  status               = ok")
        print(f"  program exit code    = 0")
        print(f"  runtime checks       = passed (instrumented BBs verified in-process)")
    elif r.returncode == -6:  # SIGABRT
        print(f"  status               = mismatch (SIGABRT)")
        print(f"  program exit code    = {r.returncode}")
        print(f"  runtime checks       = G4 violation detected, aborted")
    else:
        print(f"  status               = signaled/other")
        print(f"  program exit code    = {r.returncode}")
    return 0 if r.returncode == 0 else 1


def cmd_status(args) -> int:
    ws = DeviceWorkspace(args.workspace)
    if not os.path.exists(ws.state_path):
        print("(device not enrolled — run `enroll` first)")
        return 0
    st = ws.load_state()
    print(f"device id_i   = {st.id_i}")
    print(f"last_ver     = {st.last_ver}")
    print(f"pk_i len      = {len(st.pk_i)} B")
    print(f"C_i len       = {len(st.C_i)} B")
    print(f"h_i len       = {len(st.h_i)} B")
    print(f"s_i len       = {len(st.s_i)} B")
    # List accepted programs
    acc_root = os.path.join(ws.root, "accepted")
    if os.path.isdir(acc_root):
        print(f"accepted programs:")
        for pid in sorted(os.listdir(acc_root)):
            pid_dir = os.path.join(acc_root, pid)
            if not os.path.isdir(pid_dir):
                continue
            for ver in sorted(os.listdir(pid_dir)):
                p_path = os.path.join(pid_dir, ver, "P_dagger")
                if os.path.exists(p_path):
                    sz = os.path.getsize(p_path)
                    print(f"  {pid} v{ver}  P†={sz}B")
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> int:
    ap = argparse.ArgumentParser(description="BRIDGE Device Agent")
    ap.add_argument("--workspace", default=os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "workspace",
        "device-default",
    ))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_enroll = sub.add_parser("enroll", help="generate device state and register with broker")
    p_enroll.add_argument("--broker", required=True)
    p_enroll.add_argument("--id", required=True)
    p_enroll.add_argument("--puf-noise", type=float, default=0.05)
    p_enroll.add_argument("--force", action="store_true",
                          help="re-enroll even if state exists (rotates keys)")
    p_enroll.set_defaults(func=cmd_enroll)

    p_list = sub.add_parser("list", help="list programs available from broker")
    p_list.add_argument("--broker", required=True)
    p_list.set_defaults(func=cmd_list)

    p_pull = sub.add_parser("pull", help="download a delivery object T_i")
    p_pull.add_argument("--broker", required=True)
    p_pull.add_argument("pid")
    p_pull.add_argument("ver", type=int)
    p_pull.set_defaults(func=cmd_pull)

    p_acc = sub.add_parser("accept", help="recover + unified-accept a pulled T_i")
    p_acc.add_argument("pid")
    p_acc.add_argument("ver", type=int)
    p_acc.add_argument("--puf-noise", type=float, default=0.05)
    p_acc.set_defaults(func=cmd_accept)

    p_run = sub.add_parser("run", help="run an accepted program under QEMU (ARM instrumented runtime)")
    p_run.add_argument("pid")
    p_run.add_argument("ver", type=int)
    p_run.add_argument("--puf-noise", type=float, default=0.05)
    p_run.add_argument("--verbose", action="store_true")
    p_run.add_argument("program_args", nargs=argparse.REMAINDER,
                       help="arguments to pass to the program (use -- first)")
    p_run.set_defaults(func=cmd_run)

    p_status = sub.add_parser("status", help="show device state and accepted programs")
    p_status.set_defaults(func=cmd_status)

    args = ap.parse_args()
    # argparse REMAINDER picks up the leading '--' if present; strip it so
    # the program receives its own args verbatim.
    if hasattr(args, "program_args") and args.program_args and args.program_args[0] == "--":
        args.program_args = args.program_args[1:]
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
