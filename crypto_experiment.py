"""
Crypto experiment script: compare Hybrid (RSA-OAEP + AES-GCM) vs PQ-KEM + AES-GCM
Saves per-file metrics and overall detection metrics (accuracy, precision, recall, F1).

Usage:
  - Put sample files to test in ./test_files/
  - python crypto_experiment.py
Outputs:
  - results.csv (per-file metrics)
  - summary printed to console
"""

import os
import time
import random
import struct
import numpy as np
import pandas as pd

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding, x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# Try to import pyOQS for true PQ KEM support
try:
    import oqs
    OQS_AVAILABLE = True
except Exception:
    OQS_AVAILABLE = False

# PARAMETERS
TEST_DIR = "test_files"
RESULTS_CSV = "results.csv"
N_RUNS = 1
TAMPER_RATE = 0.25
AES_KEY_LEN = 32
AES_NONCE_LEN = 12


def load_files(folder):
    files = []
    if not os.path.exists(folder):
        os.makedirs(folder)
    for fname in os.listdir(folder):
        path = os.path.join(folder, fname)
        if os.path.isfile(path):
            with open(path, "rb") as f:
                b = f.read()
            files.append((fname, b))
    return files


def flip_random_byte(bdata: bytes) -> bytes:
    if len(bdata) == 0:
        return bdata
    arr = bytearray(bdata)
    idx = random.randrange(len(arr))
    arr[idx] ^= 0xFF
    return bytes(arr)


# ---------------- HYBRID RSA + AES ----------------
class HybridRSAAES:
    def __init__(self, rsa_bits=3072):
        self.priv = rsa.generate_private_key(public_exponent=65537, key_size=rsa_bits)
        self.pub = self.priv.public_key()

    def encrypt(self, plaintext: bytes):
        aes_key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(aes_key)
        nonce = os.urandom(AES_NONCE_LEN)
        ct = aesgcm.encrypt(nonce, plaintext, None)

        enc_key = self.pub.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        bundle = struct.pack(">I", len(enc_key)) + enc_key + nonce + ct
        metadata = {"enc_key_len": len(enc_key), "rsa_bits": self.priv.key_size}
        return bundle, metadata

    def decrypt(self, bundle: bytes):
        enc_key_len = struct.unpack(">I", bundle[:4])[0]
        enc_key = bundle[4 : 4 + enc_key_len]
        nonce = bundle[4 + enc_key_len : 4 + enc_key_len + AES_NONCE_LEN]
        ct = bundle[4 + enc_key_len + AES_NONCE_LEN :]

        aes_key = self.priv.decrypt(
            enc_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        aesgcm = AESGCM(aes_key)
        pt = aesgcm.decrypt(nonce, ct, None)
        return pt

    def key_size_bytes(self):
        pubbytes = self.pub.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        return len(pubbytes)


# ---------------- PQ KEM + AES ----------------
class PQKEMAES:
    def __init__(self, kem_name=None):
        self.use_oqs = OQS_AVAILABLE
        self.kem_name = kem_name
        if self.use_oqs:
            if self.kem_name is None:
                self.kem_name = oqs.get_kem_mechanisms()[0]
        else:
            self.sk = x25519.X25519PrivateKey.generate()
            self.pk = self.sk.public_key()

    def encap(self):
        if self.use_oqs:
            with oqs.KeyEncapsulation(self.kem_name) as kem:
                pk = kem.generate_keypair()
                ct, ss = kem.encapsulate(pk)
                return {"ct": ct, "pk": pk, "ss": ss}
        else:
            eph_sk = x25519.X25519PrivateKey.generate()
            eph_pk = eph_sk.public_key()
            shared = eph_sk.exchange(self.pk)
            return {
                "ct": eph_pk.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                ),
                "pk": self.pk.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                ),
                "ss": shared,
            }

    def decap(self, enc):
        if self.use_oqs:
            with oqs.KeyEncapsulation(self.kem_name) as kem:
                ss = kem.decapsulate(enc["ct"], enc["pk"])
                return ss
        else:
            eph_pk = x25519.X25519PublicKey.from_public_bytes(enc["ct"])
            shared = self.sk.exchange(eph_pk)
            return shared

    def encrypt(self, plaintext: bytes):
        enc = self.encap()
        ss = enc["ss"]
        aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=AES_KEY_LEN,
            salt=None,
            info=b"pqkemaes",
        ).derive(ss)
        nonce = os.urandom(AES_NONCE_LEN)
        aesgcm = AESGCM(aes_key)
        ct_payload = aesgcm.encrypt(nonce, plaintext, None)

        if self.use_oqs:
            bundle = (
                struct.pack(">I", len(enc["pk"]))
                + enc["pk"]
                + struct.pack(">I", len(enc["ct"]))
                + enc["ct"]
                + nonce
                + ct_payload
            )
            metadata = {"kem": self.kem_name}
        else:
            eph_pk = enc["ct"]
            sender_pk = enc["pk"]
            bundle = (
                struct.pack(">I", len(sender_pk))
                + sender_pk
                + struct.pack(">I", len(eph_pk))
                + eph_pk
                + nonce
                + ct_payload
            )
            metadata = {"kem": "X25519-fallback"}

        return bundle, metadata

    def decrypt(self, bundle: bytes):
        off = 0
        if self.use_oqs:
            pk_len = struct.unpack(">I", bundle[off : off + 4])[0]
            off += 4
            pk = bundle[off : off + pk_len]
            off += pk_len
            ct_len = struct.unpack(">I", bundle[off : off + 4])[0]
            off += 4
            ct = bundle[off : off + ct_len]
            off += ct_len
            nonce = bundle[off : off + AES_NONCE_LEN]
            off += AES_NONCE_LEN
            ct_payload = bundle[off:]
            enc = {"ct": ct, "pk": pk}
            ss = self.decap(enc)
        else:
            pk_len = struct.unpack(">I", bundle[off : off + 4])[0]
            off += 4
            pk = bundle[off : off + pk_len]
            off += pk_len
            eph_len = struct.unpack(">I", bundle[off : off + 4])[0]
            off += 4
            eph_pk = bundle[off : off + eph_len]
            off += eph_len
            nonce = bundle[off : off + AES_NONCE_LEN]
            off += AES_NONCE_LEN
            ct_payload = bundle[off:]
            enc = {"ct": eph_pk, "pk": pk}
            ss = self.decap(enc)

        aes_key = HKDF(
            algorithm=hashes.SHA256(),
            length=AES_KEY_LEN,
            salt=None,
            info=b"pqkemaes",
        ).derive(ss)
        aesgcm = AESGCM(aes_key)
        pt = aesgcm.decrypt(nonce, ct_payload, None)
        return pt

    def key_size_bytes(self):
        if self.use_oqs:
            return len(self.kem_name.encode("utf-8"))
        else:
            return len(
                self.pk.public_bytes(
                    encoding=serialization.Encoding.Raw,
                    format=serialization.PublicFormat.Raw,
                )
            )


# ---------------- EXPERIMENT LOGIC ----------------
def run_experiment():
    files = load_files(TEST_DIR)
    if not files:
        print(f"No files found in {TEST_DIR}. Create that directory and add test files.")
        return

    hybrid = HybridRSAAES(rsa_bits=3072)
    pq = PQKEMAES()

    rows = []
    detection_gt = {"hybrid": [], "pq": []}
    detection_pred = {"hybrid": [], "pq": []}

    for fname, data in files:
        for run in range(N_RUNS):
            for scheme_name, scheme in [("hybrid", hybrid), ("pq", pq)]:
                t0 = time.perf_counter()
                bundle, meta = scheme.encrypt(data)
                enc_time = time.perf_counter() - t0

                tampered = random.random() < TAMPER_RATE
                bundle_to_decrypt = flip_random_byte(bundle) if tampered else bundle

                t0 = time.perf_counter()
                decrypt_ok = False
                detected_tamper = False
                dec_time = None
                try:
                    plaintext_restored = scheme.decrypt(bundle_to_decrypt)
                    dec_time = time.perf_counter() - t0
                    decrypt_ok = plaintext_restored == data
                    detected_tamper = not decrypt_ok
                except Exception:
                    dec_time = time.perf_counter() - t0
                    decrypt_ok = False
                    detected_tamper = True

                rows.append(
                    {
                        "file": fname,
                        "scheme": scheme_name,
                        "rsa_or_kem": meta.get("rsa_bits", meta.get("kem", "unknown")),
                        "tampered": tampered,
                        "detected_tamper": detected_tamper,
                        "decrypt_ok": decrypt_ok,
                        "enc_time_s": enc_time,
                        "dec_time_s": dec_time,
                        "ciphertext_size_bytes": len(bundle),
                        "key_size_bytes": scheme.key_size_bytes(),
                    }
                )

                detection_gt[scheme_name].append(tampered)
                detection_pred[scheme_name].append(detected_tamper)

    def compute_metrics(y_true, y_pred):
        y_true = np.array(y_true, dtype=int)
        y_pred = np.array(y_pred, dtype=int)
        tp = int(((y_true == 1) & (y_pred == 1)).sum())
        tn = int(((y_true == 0) & (y_pred == 0)).sum())
        fp = int(((y_true == 0) & (y_pred == 1)).sum())
        fn = int(((y_true == 1) & (y_pred == 0)).sum())
        accuracy = (tp + tn) / max((tp + tn + fp + fn), 1)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        return {
            "tp": tp,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "accuracy": accuracy,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    metrics_hybrid = compute_metrics(detection_gt["hybrid"], detection_pred["hybrid"])
    metrics_pq = compute_metrics(detection_gt["pq"], detection_pred["pq"])

    df = pd.DataFrame(rows)
    df.to_csv(RESULTS_CSV, index=False)

    print("=== SUMMARY ===")
    print(
        f"Files tested: {len(files)}  per-run: {N_RUNS}  tamper rate: {TAMPER_RATE}\n"
    )
    print("Hybrid (RSA+AES-GCM) detection metrics:")
    for k, v in metrics_hybrid.items():
        print(f"  {k}: {v}")
    print("\nPQ-KEM + AES-GCM detection metrics:")
    for k, v in metrics_pq.items():
        print(f"  {k}: {v}")

    agg = df.groupby("scheme").agg(
        {
            "enc_time_s": ["mean", "std"],
            "dec_time_s": ["mean", "std"],
            "ciphertext_size_bytes": ["mean", "std"],
            "key_size_bytes": ["mean", "std"],
            "decrypt_ok": ["mean"],
        }
    )
    print("\nAggregate numerical comparison (mean, std):")
    print(agg)
    print(f"\nPer-file results saved to {RESULTS_CSV}")


if __name__ == "__main__":
    run_experiment()
