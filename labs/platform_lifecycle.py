"""Run a signed model promotion, monitored rollback and measured restore."""

from contextlib import closing
from hashlib import sha256
from secrets import token_bytes
from statistics import median
import sqlite3
from time import perf_counter_ns

from labs.assurance_signing import signature, verify

MODEL_CONTEXT = "fixture-model-registry-v1"


def lifecycle(builder):
    registry = {}
    for name, bias in (("stable", 0), ("candidate", 1)):
        artifact = str(bias).encode("ascii")
        manifest = {"release": name, "sha256": sha256(artifact).hexdigest(),
                    "source": "built-in deterministic model fixture"}
        registry[name] = (manifest, signature(builder, MODEL_CONTEXT, manifest), artifact)

    def load(name):
        manifest, proof, artifact = registry[name]
        verify(builder.public_key(), MODEL_CONTEXT, manifest, proof)
        if manifest["release"] != name or manifest["sha256"] != sha256(artifact).hexdigest():
            raise ValueError("Artifact does not match its signed registry record")
        return int(artifact)

    data = [0, 1, 1, 0, 1, 0]
    active = "stable"
    baseline = [sample ^ load(active) for sample in data]
    if baseline != data:
        raise AssertionError("Baseline validation failed")
    active = "candidate"
    samples = []
    for sample, expected in zip(data, baseline, strict=True):
        start = perf_counter_ns()
        value = sample ^ load(active)
        samples.append({"changed": value != expected, "latency_us": (perf_counter_ns() - start) / 1000})
    disagreement = sum(row["changed"] for row in samples) / len(samples)
    threshold = .10
    if disagreement > threshold:
        active = "stable"
    restored = [sample ^ load(active) for sample in data] == baseline
    manifest, proof, artifact = registry["candidate"]
    registry["candidate"] = manifest, proof, b"2"
    try:
        load("candidate")
    except ValueError:
        tamper_denied = True
    else:
        tamper_denied = False
    if not restored or not tamper_denied or active != "stable":
        raise ValueError("Fixture release gate did not restore the stable model")
    return {"scope": "deterministic mock model registry and release pipeline", "evaluated": len(samples),
            "output_disagreement_fraction": disagreement, "drift_threshold": threshold,
            "median_check_us": median(row["latency_us"] for row in samples),
            "final_release": active, "rollback_verified": restored, "tamper_denied": tamper_denied,
            "production_release": "pending independent authorization"}


def recovery(root):
    primary, backup, restored = (root / f"{name}.db" for name in ("primary", "backup", "restored"))
    with closing(sqlite3.connect(primary)) as db:
        with db:
            db.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, committed_ns INTEGER, value TEXT)")
            db.execute("INSERT INTO records VALUES (1, ?, 'verified baseline')", (perf_counter_ns(),))
        with closing(sqlite3.connect(backup)) as target:
            db.backup(target)
        with db:
            db.execute("INSERT INTO records VALUES (2, ?, 'after checkpoint')", (perf_counter_ns(),))
        expected, current_ns = db.execute("SELECT COUNT(*), MAX(committed_ns) FROM records").fetchone()
    started = perf_counter_ns()
    primary.write_bytes(b"simulated failed database")
    try:
        with closing(sqlite3.connect(primary)) as unavailable:
            unavailable.execute("SELECT * FROM records").fetchall()
    except sqlite3.DatabaseError:
        pass
    else:
        raise AssertionError("Outage fixture remained readable")
    with closing(sqlite3.connect(backup)) as source, closing(sqlite3.connect(restored)) as target:
        source.backup(target)
        rows = target.execute("SELECT committed_ns, value FROM records").fetchall()
        if target.execute("PRAGMA integrity_check").fetchone() != ("ok",) or [r[1] for r in rows] != ["verified baseline"]:
            raise ValueError("Restored database failed service readiness")
    finished = perf_counter_ns()
    return {"scope": "measured local SQLite restoration with injected corruption",
            "restore_time_ms": (finished - started) / 1e6,
            "committed_time_gap_ms": (current_ns - rows[0][0]) / 1e6,
            "committed_records_lost": expected - len(rows), "restored_records": len(rows),
            "rto_definition": "injected failure through validated read on restored database",
            "rpo_definition": "latest committed timestamp minus newest recovered commit"}


def pqc_envelope():
    from cryptography.exceptions import InvalidSignature, InvalidTag
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    recipient = MLKEM768PrivateKey.generate()
    signer = MLDSA65PrivateKey.generate()
    secret, encapsulation = recipient.public_key().encapsulate()
    domain = b"portfolio-encrypted-fixture-v1"
    def cipher(shared):
        key = HKDF(algorithm=SHA256(), length=32, salt=None, info=domain).derive(shared)
        return AESGCM(key)

    nonce = token_bytes(12)
    ciphertext = cipher(secret).encrypt(nonce, b"synthetic audit summary", domain)
    envelope = domain + encapsulation + nonce + ciphertext
    proof = signer.sign(envelope)
    signer.public_key().verify(proof, envelope)
    check = cipher(recipient.decapsulate(encapsulation)).decrypt(nonce, ciphertext, domain)
    try:
        signer.public_key().verify(proof, envelope + b"x")
    except InvalidSignature:
        alteration_denied = True
    else:
        alteration_denied = False
    try:
        wrong = MLKEM768PrivateKey.generate().decapsulate(encapsulation)
        cipher(wrong).decrypt(nonce, ciphertext, domain)
    except InvalidTag:
        wrong_key_denied = True
    else:
        wrong_key_denied = False
    if check != b"synthetic audit summary" or not alteration_denied or not wrong_key_denied:
        raise ValueError("Envelope acceptance failed")
    return {"scope": "single offline test envelope", "algorithms": ["ML-KEM-768", "ML-DSA-65", "AES-256-GCM"],
            "envelope_sha256": sha256(envelope).hexdigest(), "encapsulation_bytes": len(encapsulation),
            "signature_bytes": len(proof), "roundtrip_passed": True, "altered_envelope_denied": alteration_denied,
            "wrong_recipient_denied": wrong_key_denied, "production_protocol_validation": "pending"}
