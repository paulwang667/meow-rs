"""Only short-lived processes, synthetic records, private Unix sockets and loopback TLS."""
import hashlib
import hmac
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack, contextmanager
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "geo-lab"))
import lab
import mirror
import recovery

BIN = Path(os.environ["GEO_TEST_BIN"]).resolve()
ZERO = bytes(32)
KEY = b"fixture-account-key"


def record(seq):
    return dict(seq=seq, at=seq, account="acct-test", actor="masked",
                command=dict(op="consent" if seq == 1 else "revoke", revision=seq-1,
                             digest="terms", binding="scope"),
                status="consented" if seq == 1 else "revoked",
                consent=1 if seq == 1 else None, approval=None, frozen=None)


def encode(value):
    return json.dumps(value, separators=(",", ":")).encode()


def journal(path, events):
    mac = hmac.digest(hashlib.sha256(KEY).digest(), b"meow-geo-review-v1\0history\0"+encode(events), "sha256")
    (path / "review.json").write_bytes(encode(dict(events=events, mac=mac.hex())))
    (path / "review.lock").touch()


@contextmanager
def serve(root, endpoint):
    process = subprocess.Popen([BIN/"geo_witness", "serve", root, endpoint])
    try:
        for _ in range(500):
            if endpoint.exists():
                break
            assert process.poll() is None
            time.sleep(0.01)
        yield
    finally:
        process.terminate()
        process.wait(timeout=4)


class MirrorTests(unittest.TestCase):
    def setUp(self):
        stack = self.stack = ExitStack()
        self.addCleanup(stack.close)
        self.root = root = Path(stack.enter_context(tempfile.TemporaryDirectory(dir="/tmp")))
        lab.certificates(root)
        self.uid = os.geteuid()
        self.key = root/"account.key"
        self.key.write_bytes(KEY+b"\n")
        self.key.chmod(0o600)
        for name in ["review", "local", "remote"]:
            (root/name).mkdir(mode=0o700)
        for name in ["local", "remote"]:
            subprocess.run([BIN/"geo_witness", "init", root/name], check=True)
        self.local = root/"primary"
        self.other = root/"other"
        self.client = root/"relay"
        self.local_proc = ExitStack()
        stack.enter_context(self.local_proc)
        self.local_proc.enter_context(serve(root/"local", self.local))
        self.remote_proc = ExitStack()
        stack.enter_context(self.remote_proc)
        self.remote_proc.enter_context(serve(root/"remote", self.other))
        self.receiver = mirror.Receiver(("127.0.0.1", 0), self.other, self.uid,
                                        mirror.tls(root/"collector.crt", root/"collector.key", root/"cp-client.crt", True))
        self.addr = stack.enter_context(lab.running(self.receiver))
        self.remote = mirror.Remote(self.addr, mirror.tls(root/"cp-client.crt", root/"cp-client.key", root/"collector.crt", False))
        self.relay = mirror.Relay(self.client, self.uid, self.local, self.uid, self.remote)
        stack.enter_context(lab.running(self.relay))
        self.head, self.seq = ZERO, 0

    def ask(self, append=False):
        event = hashlib.sha256(encode(record(self.seq+1))).digest() if append else ZERO
        packet = bytes([int(append)])+self.seq.to_bytes(8,"big")+self.head+event
        answer = mirror.unix(self.client, self.uid, packet)
        if append:
            self.seq += 1
            self.head = hashlib.sha256(b"geo-review-chain-v1"+self.head+event).digest()
        self.assertEqual(answer, self.head)
        return packet

    def test_paired_commits_and_stale_write(self):
        req = self.ask(True)
        with self.assertRaises(OSError):
            mirror.unix(self.client, self.uid, req)
        self.ask(True)
        self.ask()
        for name in ["local","remote"]:
            data = (self.root/name/"receipts").read_bytes()
            self.assertEqual(len(data), 208)
            self.assertNotIn(b"masked", data)
        self.assertNotEqual((self.root/"local/key").read_bytes(), (self.root/"remote/key").read_bytes())

    def test_kernel_uid_mismatch_is_rejected_before_forwarding(self):
        self.relay.caller += 1
        with self.assertRaises(OSError):
            self.ask(True)
        self.assertEqual((self.root/"local/receipts").stat().st_size, 0)
        self.relay.caller = self.uid
        self.relay.writer += 1
        with self.assertRaises(OSError):
            self.ask(True)
        self.assertEqual((self.root/"remote/receipts").stat().st_size, 0)

    def test_mtls_rejects_wrong_client_and_server(self):
        for context in [lab.client(self.root), lab.client(self.root,"www"),lab.client(self.root,"cp","www")]:
            context.pinned_peer = ssl.PEM_cert_to_DER_cert((self.root/"collector.crt").read_text())
            with self.assertRaises(OSError):
                mirror.Remote(self.addr,context)(bytes(73))
        self.ask()

    def test_remote_outage_blocks_both_operations(self):
        self.remote_proc.close()
        for op in [False, True]:
            with self.assertRaises(OSError):
                self.ask(op)
        self.assertEqual((self.root/"local/receipts").stat().st_size, 0)

    def test_restore_and_refuse_joint_rollback(self):
        root=self.root
        self.ask(True)
        journal(root/"review",[record(1)])
        old=f"1:{self.head.hex()}"
        self.local_proc.close()
        escrow=root/"escrow"
        escrow.write_bytes((root/"local/key").read_bytes())
        escrow.chmod(0o600)
        def copy(action, role, source, dest, pin):
            recovery.copy_verified(action,role,root/source,root/dest,
                                   self.key if role=="review" else escrow,pin,BIN)
        for role, path in [("review","review"),("witness","local")]:
            copy("backup",role,path,role+"-old",old)
        self.assertFalse((root/"witness-old/key").exists())
        self.local_proc.enter_context(serve(root/"local", root/"second"))
        self.relay.local=root/"second"
        self.ask(True)
        current=f"2:{self.head.hex()}"
        journal(root/"review",[record(1),record(2)])
        self.local_proc.close()
        for role, path in [("review","review"),("witness","local")]:
            copy("backup",role,path,role+"-backup",current)
            with self.assertRaises((ValueError,OSError)):
                copy("restore",role,role+"-old",role+"-rejected",current)
            self.assertFalse((root/(role+"-rejected")).exists())
            copy("restore",role,role+"-old",role+"-rolled",old)
            copy("restore",role,role+"-backup",role+"-restored",current)
            with self.assertRaises((ValueError,OSError)):
                copy("restore",role,role+"-backup",role+"-restored",current)
        for suffix, success in [("rolled",False),("restored",True)]:
            with serve(root/("witness-"+suffix),root/suffix):
                self.relay.local=root/suffix
                check=subprocess.run([BIN/"geo_review","checkpoint",root/("review-"+suffix),self.key,self.client],
                                     capture_output=True,timeout=5)
                self.assertEqual(check.returncode==0,success,check.stderr)
        (root/"review-backup/review.json").write_bytes(b"bad")
        with self.assertRaises((ValueError,OSError)):
            copy("restore","review","review-backup","broken",current)
        self.assertFalse((root/"broken").exists())

    def test_offsite_restore_then_restart_all_from_independent_copies(self):
        root = self.root
        self.ask(True)
        self.ask(True)
        journal(root/"review", [record(1), record(2)])
        pin = f"2:{self.head.hex()}"
        self.remote_proc.close()
        self.local_proc.close()

        for name in ("review", "local", "remote"):
            role = "review" if name == "review" else "witness"
            key = self.key if role == "review" else root/name/"key"
            escrow = root/(name+"-escrow")
            escrow.write_bytes(key.read_bytes())
            escrow.chmod(0o600)
            snapshot = root/(name+"-snapshot")
            recovery.copy_verified("backup", role, root/name, snapshot, key, pin, BIN)
            self.assertFalse((snapshot/"key").exists())
            if name == "remote":
                with self.assertRaises(ValueError):
                    recovery.copy_verified("restore", role, snapshot, root/"wrong-site",
                                           root/"local-escrow", pin, BIN)
            recovery.copy_verified("restore", role, snapshot, root/(name+"-new"), escrow, pin, BIN)

        with serve(root/"local-new", root/"new-primary"), serve(root/"remote-new", root/"new-peer"):
            self.relay.local = root/"new-primary"
            self.receiver.local = root/"new-peer"
            result = subprocess.check_output([BIN/"geo_review", "checkpoint", root/"review-new",
                                              root/"review-escrow", self.client], timeout=5)
            self.assertEqual(result.strip(), f"seq=2 head={self.head.hex()}".encode())
            self.ask()

    def test_lock_file_cannot_smuggle_data_into_review_backup(self):
        self.ask(True)
        source = self.root/"review"
        journal(source, [record(1)])
        (source/"review.lock").write_bytes(b"unexpected content")
        dest = self.root/"snapshot"
        with self.assertRaises(ValueError):
            recovery.copy_verified("backup", "review", source, dest, self.key,
                                   f"1:{self.head.hex()}", BIN)
        self.assertFalse(dest.exists())

    def test_rebuild_either_station_from_digest_tail_and_local_escrow(self):
        self.ask(True)
        base = f"1:{self.head.hex()}"
        root = self.root
        self.local_proc.close()
        self.remote_proc.close()
        for site in ("local", "remote"):
            recovery.copy_verified("backup", "witness", root/site, root/(site+"-snapshot"),
                                   root/site/"key", base, BIN)
            recovery.copy_verified("restore", "witness", root/(site+"-snapshot"), root/(site+"-old"),
                                   root/site/"key", base, BIN)
        self.relay.local = root/"primary-live"
        self.receiver.local = root/"other-live"
        with serve(root/"local", self.relay.local), serve(root/"remote", self.receiver.local):
            for _ in range(3):
                self.ask(True)
        latest = f"4:{self.head.hex()}"
        journal(root/"review", [record(i) for i in range(1, 5)])

        def witness(*args, ok=True):
            result = subprocess.run([BIN/"geo_witness", *args], timeout=10, capture_output=True)
            self.assertEqual(result.returncode == 0, ok, result.stderr)

        for source, dest in [("local", "remote"), ("remote", "local")]:
            tail = root/(dest+"-tail")
            stale = root/(dest+"-old")
            new = root/(dest+"-rebuilt")
            witness("export-tail", root/source, "1:"+"f"*64, latest, tail, ok=False)
            self.assertFalse(tail.exists())
            witness("export-tail", root/source, base, latest, tail)
            self.assertEqual(tail.stat().st_mode & 0o777, 0o600)
            content = tail.read_bytes()
            self.assertEqual(len(content), 3*32)
            self.assertNotIn((root/source/"key").read_bytes(), content)
            for invalid in (content[:-1], content+b"x", content[::-1]):
                tail.write_bytes(invalid)
                witness("rebuild", stale, base, latest, tail, new, ok=False)
                self.assertFalse(new.exists())
            tail.write_bytes(content)
            witness("rebuild", stale, base, latest, tail, new)
            witness("rebuild", stale, base, latest, tail, new, ok=False)
            for name in ("key", "receipts", "head"):
                self.assertEqual((new/name).read_bytes(), (root/dest/name).read_bytes())
            self.assertEqual((stale/"receipts").stat().st_size, 104)

        self.relay.local = root/"primary-back"
        self.receiver.local = root/"other-back"
        with serve(root/"local-rebuilt", self.relay.local), serve(root/"remote-rebuilt", self.receiver.local):
            check = subprocess.check_output([BIN/"geo_review", "checkpoint", root/"review", self.key, self.client])
            self.assertEqual(check.strip(), f"seq=4 head={self.head.hex()}".encode())
            self.ask(True)
            self.ask()

    def test_real_tls_ack_loss_requires_explicit_completion(self):
        def lose_ack(raw):
            with self.receiver.ctx.wrap_socket(raw, server_side=True) as peer:
                mirror.verify(peer, self.receiver.ctx)
                mirror.unix(self.other, self.uid, mirror.receive(peer, 73))
                # Simulate losing the return path after the remote fsync.

        self.ask(True)
        normal = self.receiver.exchange
        self.receiver.exchange = lose_ack
        with self.assertRaises(OSError):
            self.ask(True)
        self.receiver.exchange = normal
        self.assertEqual((self.root/"local/receipts").stat().st_size, 104)
        self.assertEqual((self.root/"remote/receipts").stat().st_size, 208)
        with self.assertRaises(OSError):
            self.ask()
        with self.assertRaises(OSError):
            self.ask(True)
        digest = hashlib.sha256(encode(record(2))).digest()
        target = hashlib.sha256(b"geo-review-chain-v1"+self.head+digest).digest()
        mirror.finish(self.local, self.uid, self.remote, 2, self.head, target, digest)
        self.seq, self.head = 2, target
        self.ask()
        self.ask(True)

    def test_finish_only_remote_confirmed_last_decision(self):
        req = self.ask(True)
        journal(self.root/"review",[record(1),record(2)])
        digest=hashlib.sha256(encode(record(2))).digest()
        previous=self.head
        target=hashlib.sha256(b"geo-review-chain-v1"+previous+digest).digest()
        proof=subprocess.check_output([BIN/"geo_review","last-digest", self.root/"review",self.key])
        self.assertEqual(proof.decode().strip(),f"seq=2 head={target.hex()} digest={digest.hex()}")
        packet=b"\1"+(1).to_bytes(8,"big")+previous+digest
        args=(self.local,self.uid,self.remote,2,previous,target,digest)
        # No repair may promote an event that never reached the remote.
        with self.assertRaises(OSError):
            mirror.finish(*args)
        self.assertEqual(self.remote(packet),target)
        with self.assertRaises(OSError):
            self.ask()
        with self.assertRaises(ValueError):
            mirror.finish(*args[:-1],req[41:])
        mirror.finish(*args)
        self.seq,self.head=2,target
        self.ask()
        with self.assertRaises(OSError):
            mirror.finish(*args)

    def test_corrupt_witness_and_wrong_key_never_published(self):
        self.ask(True)
        pin=f"1:{self.head.hex()}"
        src=self.root/"local"
        dst=self.root/"copy"
        with self.assertRaises(OSError):
            recovery.copy_verified("backup","witness",src,dst,src/"key",pin,BIN)
        self.local_proc.close()
        with self.assertRaises(ValueError):
            recovery.copy_verified("backup","witness",src,dst,self.key,pin,BIN)
        self.assertFalse(dst.exists())
        (src/"receipts").write_bytes(b"truncated")
        with self.assertRaises(ValueError):
            recovery.copy_verified("backup","witness",src,dst,src/"key",pin,BIN)
        self.assertFalse(dst.exists())

    def test_role_policy_no_shared_or_root_accounts(self):
        mirror.roles([1,2,3])
        for ids in [[0,2,3],[2,2,3]]:
            with self.assertRaises(ValueError):
                mirror.roles(ids)

def controller_case(executable, capacity):
    # Explicit lab path only. No UID exception exists in the deployed CLI.
    with ExitStack() as stack:
        case=MirrorTests("test_paired_commits_and_stale_write")
        stack.callback(case.doCleanups)
        case.setUp()
        env=dict(os.environ,MEOW_TEST_REVIEW_CHILD="1",MEOW_GEO_REVIEW_DIR=str(case.root/"review"),
                 MEOW_GEO_WITNESS_SOCKET=str(case.client))
        env.pop("MEOW_GEO_PILOT_DIR",None)
        env.pop("MEOW_GEO_CHECK",None)
        name = "review_multi_subject_capacity" if capacity else "geo_review_controller"
        subprocess.run([executable,"--exact",name,"--nocapture"],
                       env=env,timeout=100,check=True)
        case.remote_proc.close()
        case.local_proc.close()
        def verify(role):
            return subprocess.check_output([BIN/"geo_witness","verify",case.root/role])
        checkpoint=verify("local")
        assert verify("remote")==checkpoint
        expected = 97 if capacity else (7 if "MEOW_TEST_GEO_BROWSER" in env else 3)
        assert checkpoint.startswith(f"seq={expected} ".encode())
        print("PASS: controller and two independent witnesses agree",checkpoint.decode().split()[0])


if __name__=="__main__":
    controller_case(sys.argv[1],sys.argv[2:] == ["capacity"])
