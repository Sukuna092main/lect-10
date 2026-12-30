import argparse
import base64
import json
import math
import secrets
import socket
import socketserver
import sys
import threading
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HOST = "127.0.0.1"
PORT = 9101
LIMIT = 1024 * 1024
DEFAULT_CAPACITY = 8  # N=8 leaves -> binary tree height h = log2(8) = 3


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("Expected base64 string")
    return base64.b64decode(text.encode("ascii"), validate=True)


def aes_seal(key: bytes, plaintext: bytes, aad: bytes = b"") -> dict:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {"nonce": b64e(nonce), "ct": b64e(ct)}


def aes_open(key: bytes, box: dict, aad: bytes = b"") -> bytes:
    if not isinstance(box, dict) or not {"nonce", "ct"} <= box.keys():
        raise ValueError("Malformed AES-GCM box")
    nonce, ct = b64d(box["nonce"]), b64d(box["ct"])
    if len(nonce) != 12:
        raise ValueError("Invalid GCM nonce length")
    return AESGCM(key).decrypt(nonce, ct, aad)


def evaluate_abac(role: str, action: str, time_str: str | None = None) -> tuple[bool, str]:
    """ABAC rule (Slide 38): ALLOW IF Role == 'Publisher' AND Action == 'Multicast' AND 08:00 <= Time <= 18:00."""
    # Note: accepts optional HH:MM for deterministic lab testing; production enforces server clock + signed claims.
    now_str = time_str or datetime.now().strftime("%H:%M")
    try:
        hh, mm = map(int, now_str.split(":"))
        if not (0 <= hh <= 23 and 0 <= mm <= 59):
            raise ValueError
    except ValueError:
        return False, f"Invalid time format '{now_str}'"

    minutes = hh * 60 + mm
    if action != "Multicast":
        return False, f"Action '{action}' not permitted"
    if role != "Publisher":
        return False, f"Role '{role}' is not Publisher"
    if not (8 * 60 <= minutes <= 18 * 60):
        return False, f"Time {now_str} outside allowed window [08:00, 18:00]"
    return True, f"Role={role}, Action={action}, Time={now_str}"


class LKHTree:
    """0-indexed complete binary LKH tree: node 0 is root group key K_0, leaves are [N-1 .. 2N-2]."""

    def __init__(self, capacity: int = DEFAULT_CAPACITY):
        if capacity < 2 or (capacity & (capacity - 1)) != 0:
            raise ValueError("Capacity must be a power of 2 >= 2")
        self.capacity = capacity
        self.height = int(math.log2(capacity))
        self.leaf_offset = capacity - 1
        # Note: fixed-size in-memory binary tree of N slots; large deployments resize dynamically or use subgroups.
        self.keys: dict[int, bytes] = {
            i: secrets.token_bytes(32) for i in range(2 * capacity - 1)
        }
        self.member_to_leaf: dict[str, int] = {}
        self.root_epoch = 0

    def path_to_root(self, leaf: int) -> list[int]:
        """Return ancestor node IDs from parent of leaf up to root 0 (bottom-up)."""
        path = []
        cur = leaf
        while cur > 0:
            cur = (cur - 1) // 2
            path.append(cur)
        return path

    def join(self, member_id: str) -> tuple[int, dict[int, bytes], list[dict]]:
        if member_id in self.member_to_leaf:
            raise ValueError(f"{member_id} already in group")
        used = set(self.member_to_leaf.values())
        free_leaves = [self.leaf_offset + i for i in range(self.capacity) if (self.leaf_offset + i) not in used]
        if not free_leaves:
            raise ValueError("Group capacity full")

        leaf = free_leaves[0]
        self.member_to_leaf[member_id] = leaf
        self.keys[leaf] = secrets.token_bytes(32)

        # Forward secrecy: rotate every ancestor KEK on path to root; encrypt each new KEK under its old KEK (h blocks)
        rekey_blocks = []
        path = self.path_to_root(leaf)
        for node_id in path:
            old_kek = self.keys[node_id]
            new_kek = secrets.token_bytes(32)
            self.keys[node_id] = new_kek
            aad = f"rekey:{node_id}:{node_id}".encode("utf-8")
            rekey_blocks.append(
                {
                    "node_id": node_id,
                    "enc_by": node_id,
                    "box": aes_seal(old_kek, new_kek, aad=aad),
                }
            )
        self.root_epoch += 1
        member_keys = {leaf: self.keys[leaf], **{n: self.keys[n] for n in path}}
        return leaf, member_keys, rekey_blocks

    def leave(self, member_id: str) -> tuple[int, list[dict]]:
        leaf = self.member_to_leaf.pop(member_id, None)
        if leaf is None:
            raise ValueError(f"{member_id} not in group")
        self.keys[leaf] = secrets.token_bytes(32)  # invalidate departed leaf key

        # Backward secrecy: rotate ancestors bottom-up; encrypt each new KEK under non-departing children (<= d*h blocks)
        rekey_blocks = []
        path = self.path_to_root(leaf)
        for node_id in path:
            new_kek = secrets.token_bytes(32)
            self.keys[node_id] = new_kek
            for child in (2 * node_id + 1, 2 * node_id + 2):
                if child == leaf:
                    continue  # departing member must never receive new ancestor KEK
                aad = f"rekey:{node_id}:{child}".encode("utf-8")
                rekey_blocks.append(
                    {
                        "node_id": node_id,
                        "enc_by": child,
                        "box": aes_seal(self.keys[child], new_kek, aad=aad),
                    }
                )
        self.root_epoch += 1
        return leaf, rekey_blocks


class KeyServerState:
    def __init__(self, capacity: int = DEFAULT_CAPACITY):
        self.tree = LKHTree(capacity)
        self.lock = threading.Lock()
        self.conns: dict[str, tuple[socket.socket, threading.Lock, str]] = {}
        print(
            f"[KEY_SERVER] LKH Binary Tree Initialized (N={capacity} Members, Height h={self.tree.height}).",
            flush=True,
        )

    def _push(self, member_id: str, msg: dict):
        entry = self.conns.get(member_id)
        if not entry:
            return
        sock, wlock, _ = entry
        raw = (json.dumps(msg) + "\n").encode("utf-8")
        try:
            with wlock:
                sock.sendall(raw)
        except OSError:
            pass

    def broadcast(self, msg: dict, exclude: str | None = None):
        targets = [mid for mid in list(self.conns) if mid != exclude]
        for mid in targets:
            self._push(mid, msg)


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def run_server(port: int, capacity: int = DEFAULT_CAPACITY):
    state = KeyServerState(capacity)

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            member_id = None
            wlock = threading.Lock()
            try:
                while True:
                    try:
                        line = self.rfile.readline(LIMIT)
                    except OSError:
                        break
                    if not line:
                        break
                    try:
                        req = json.loads(line.decode("utf-8"))
                        if not isinstance(req, dict):
                            raise ValueError("Request must be a JSON object")
                        mtype = req.get("type")

                        if mtype == "JOIN":
                            mid = req.get("member_id")
                            role = req.get("role", "Subscriber")
                            if not isinstance(mid, str) or not mid:
                                raise ValueError("Invalid member_id")
                            with state.lock:
                                leaf, mkeys, blocks = state.tree.join(mid)
                                state.conns[mid] = (self.connection, wlock, role)
                                epoch = state.tree.root_epoch
                                member_id = mid
                            print(
                                f"[{mid}] Joining Group... LKH Rekey Sent: {len(blocks)} Encrypted Blocks.",
                                flush=True,
                            )
                            # Broadcast join rekey blocks to existing members, send path keys directly to joining member
                            state.broadcast(
                                {"type": "REKEY", "reason": "JOIN", "actor": mid, "epoch": epoch, "blocks": blocks},
                                exclude=mid,
                            )
                            resp = {
                                "type": "JOIN_OK",
                                "ok": True,
                                "leaf": leaf,
                                "epoch": epoch,
                                "keys": {str(k): b64e(v) for k, v in mkeys.items()},
                            }

                        elif mtype == "LEAVE":
                            if not member_id:
                                raise ValueError("Not joined")
                            with state.lock:
                                _, blocks = state.tree.leave(member_id)
                                epoch = state.tree.root_epoch
                                state.conns.pop(member_id, None)
                            print(
                                f"[{member_id}] Leaving Group... Executing Backward Secrecy Rekey.",
                                flush=True,
                            )
                            print(
                                f"[KEY_SERVER] Generated {len(blocks)} Rekey Blocks (<= d*h = 2*{state.tree.height}). Revoked {member_id}.",
                                flush=True,
                            )
                            state.broadcast(
                                {"type": "REKEY", "reason": "LEAVE", "actor": member_id, "epoch": epoch, "blocks": blocks}
                            )
                            resp = {"type": "LEAVE_OK", "ok": True, "rekey_blocks": len(blocks), "epoch": epoch}
                            member_id = None

                        elif mtype == "MULTICAST":
                            if not member_id:
                                raise ValueError("Not joined")
                            text = req.get("message")
                            if not isinstance(text, str):
                                raise ValueError("Message must be string")
                            with state.lock:
                                role = state.conns[member_id][2]
                                root_key = state.tree.keys[0]
                                epoch = state.tree.root_epoch

                            allowed, detail = evaluate_abac(role, "Multicast", req.get("time"))
                            if not allowed:
                                print(
                                    f"[ABAC_ENGINE] Policy Evaluation DENIED ({detail}) -> Multicast Blocked.",
                                    flush=True,
                                )
                                resp = {"type": "MULTICAST_RES", "ok": False, "error": f"ABAC_DENIED: {detail}"}
                            else:
                                aad = f"group:epoch:{epoch}".encode("utf-8")
                                payload = json.dumps({"sender": member_id, "text": text}).encode("utf-8")
                                box = aes_seal(root_key, payload, aad=aad)
                                print(
                                    f"[KEY_SERVER] Multicast Dispatch: AES-256 Payload Encrypted under Root Key K_0 (epoch={epoch}).",
                                    flush=True,
                                )
                                print("[ABAC_ENGINE] Policy Evaluation PASSED -> Multicast Delivered.", flush=True)
                                mcast_pkt = {"type": "MULTICAST_MSG", "epoch": epoch, "box": box}
                                state.broadcast(mcast_pkt)
                                resp = {"type": "MULTICAST_RES", "ok": True, "packet": mcast_pkt}
                        else:
                            resp = {"type": "ERROR", "ok": False, "error": f"Unknown type '{mtype}'"}
                    except Exception as exc:
                        resp = {"type": "ERROR", "ok": False, "error": str(exc)}

                    with wlock:
                        self.connection.sendall((json.dumps(resp) + "\n").encode("utf-8"))
            finally:
                if member_id:
                    with state.lock:
                        state.conns.pop(member_id, None)
                        if member_id in state.tree.member_to_leaf:
                            state.tree.leave(member_id)

    with ThreadingTCPServer((HOST, port), Handler) as srv:
        print(f"[KEY_SERVER] Listening on {HOST}:{port}", flush=True)
        srv.serve_forever()


class GroupClient:
    def __init__(self, member_id: str, role: str = "Subscriber", port: int = PORT):
        self.member_id = member_id
        self.role = role
        self.sock = socket.create_connection((HOST, port), timeout=5.0)
        self.sock.settimeout(None)  # keep persistent reader open indefinitely while waiting for server pushes
        self.rfile = self.sock.makefile("rb")
        self.wlock = threading.Lock()
        self.keys: dict[int, bytes] = {}
        self.epoch = 0
        self.inbox: list[dict] = []
        self.raw_packets: list[dict] = []
        self.rekey_events: list[dict] = []
        self._pending_resp: dict | None = None
        self._resp_event = threading.Event()
        self._running = True
        self._reader = threading.Thread(target=self._read_loop, daemon=True)
        self._reader.start()

    def _read_loop(self):
        try:
            while self._running:
                line = self.rfile.readline(LIMIT)
                if not line:
                    break
                msg = json.loads(line.decode("utf-8"))
                mtype = msg.get("type")
                if mtype == "REKEY":
                    self._apply_rekey(msg)
                elif mtype == "MULTICAST_MSG":
                    self.raw_packets.append(msg)
                    self._handle_multicast(msg)
                else:
                    self._pending_resp = msg
                    self._resp_event.set()
        except OSError:
            pass

    def _apply_rekey(self, msg: dict):
        updated = []
        for blk in msg["blocks"]:
            enc_by = blk["enc_by"]
            node_id = blk["node_id"]
            if enc_by in self.keys:
                aad = f"rekey:{node_id}:{enc_by}".encode("utf-8")
                try:
                    new_kek = aes_open(self.keys[enc_by], blk["box"], aad=aad)
                    self.keys[node_id] = new_kek
                    updated.append(node_id)
                except InvalidTag:
                    pass
        if 0 in updated:
            self.epoch = msg["epoch"]
            print(
                f"[{self.member_id}] Received Rekey Msg -> Updated Path Keys to Root Key K_0 (epoch={self.epoch}).",
                flush=True,
            )
        self.rekey_events.append({"reason": msg["reason"], "updated": updated, "epoch": msg["epoch"]})

    def _handle_multicast(self, msg: dict):
        aad = f"group:epoch:{msg['epoch']}".encode("utf-8")
        try:
            plain = aes_open(self.keys[0], msg["box"], aad=aad)
            data = json.loads(plain.decode("utf-8"))
            self.inbox.append(data)
            print(
                f"[{self.member_id}] Decrypted Multicast (epoch={msg['epoch']}) from {data['sender']}: {data['text']}",
                flush=True,
            )
        except (InvalidTag, KeyError):
            print(f"[{self.member_id}] Failed to decrypt multicast (epoch={msg['epoch']}).", flush=True)

    def _request(self, payload: dict) -> dict:
        self._resp_event.clear()
        with self.wlock:
            self.sock.sendall((json.dumps(payload) + "\n").encode("utf-8"))
        if not self._resp_event.wait(timeout=3.0):
            raise TimeoutError("Key Server did not respond")
        return self._pending_resp

    def join(self) -> dict:
        resp = self._request({"type": "JOIN", "member_id": self.member_id, "role": self.role})
        if not resp.get("ok"):
            raise RuntimeError(resp.get("error"))
        self.keys = {int(k): b64d(v) for k, v in resp["keys"].items()}
        self.epoch = resp["epoch"]
        return resp

    def multicast(self, message: str, time_str: str | None = None) -> dict:
        return self._request({"type": "MULTICAST", "message": message, "time": time_str})

    def leave(self) -> dict:
        return self._request({"type": "LEAVE"})

    def try_decrypt(self, packet: dict) -> dict:
        aad = f"group:epoch:{packet['epoch']}".encode("utf-8")
        return json.loads(aes_open(self.keys[0], packet["box"], aad=aad).decode("utf-8"))

    def close(self):
        self._running = False
        try:
            self.sock.close()
        except OSError:
            pass


def run_interactive_client(member_id: str, role: str, port: int):
    client = GroupClient(member_id, role=role, port=port)
    try:
        client.join()
        print(f"[{member_id}] Joined as {role} | Holding {len(client.keys)} LKH keys (epoch={client.epoch}).", flush=True)
        print("Commands: send <message> | send_at <HH:MM> <message> | keys | leave | quit", flush=True)
        for line in sys.stdin:
            cmd = line.strip()
            if not cmd:
                continue
            if cmd == "quit":
                break
            if cmd == "keys":
                print(f"[{member_id}] epoch={client.epoch}, node_ids={sorted(client.keys)}", flush=True)
            elif cmd == "leave":
                print(client.leave(), flush=True)
                break
            elif cmd.startswith("send_at "):
                parts = cmd.split(" ", 2)
                if len(parts) < 3:
                    print("Usage: send_at <HH:MM> <message>", flush=True)
                else:
                    res = client.multicast(parts[2], time_str=parts[1])
                    if not res.get("ok"):
                        print(f"[{member_id}] BLOCKED: {res.get('error')}", flush=True)
            elif cmd.startswith("send "):
                res = client.multicast(cmd[5:])
                if not res.get("ok"):
                    print(f"[{member_id}] BLOCKED: {res.get('error')}", flush=True)
            else:
                print("Unknown command.", flush=True)
    finally:
        client.close()


def main():
    parser = argparse.ArgumentParser(description="Lect 10: Secure Group Multicast (LKH + AES-256-GCM) & ABAC Simulator")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_srv = sub.add_parser("server")
    p_srv.add_argument("--port", type=int, default=PORT)
    p_srv.add_argument("--capacity", type=int, default=DEFAULT_CAPACITY)

    p_cli = sub.add_parser("client")
    p_cli.add_argument("member_id")
    p_cli.add_argument("--role", choices=("Publisher", "Subscriber"), default="Subscriber")
    p_cli.add_argument("--port", type=int, default=PORT)

    args = parser.parse_args()
    if args.cmd == "server":
        run_server(args.port, args.capacity)
    elif args.cmd == "client":
        run_interactive_client(args.member_id, args.role, args.port)


if __name__ == "__main__":
    main()
