"""Fictional non-NSS cryptographic inventory and measured primitive compatibility."""
from time import perf_counter_ns

INVENTORY = (
    ("GW-TLS", "key establishment", "X25519", 5, 10, True, "Gateway", 720000),
    ("DR-TUNNEL", "key establishment", "P-256", 5, 12, False, "Continuity", 440000),
    ("BUILD-SIGN", "signature", "RSA-3072", 5, 8, False, "Release Engineering", 550000),
    ("API-ID", "signature", "ECDSA P-256", 4, 4, True, "Identity", 310000),
    ("BACKUP", "symmetric encryption", "AES-256", 5, 15, False, "Storage", 120000),
    ("LOG-DIGEST", "hash", "SHA-384", 3, 3, False, "Security Operations", 65000),
)
MEMO = "https://www.whitehouse.gov/wp-content/uploads/2026/06/m-26-15-execution-of-the-migration-to-post-quantum-cryptography.pdf"


def compatibility():
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

    start = perf_counter_ns()
    x1, x2 = X25519PrivateKey.generate(), X25519PrivateKey.generate()
    classical = x1.exchange(x2.public_key()) == x2.exchange(x1.public_key())
    kem = MLKEM768PrivateKey.generate()
    secret, encapsulation = kem.public_key().encapsulate()
    recovered = secret == kem.decapsulate(encapsulation)
    unrelated_key = MLKEM768PrivateKey.generate()
    wrong_key_no_match = secret != unrelated_key.decapsulate(encapsulation)
    signer = MLDSA65PrivateKey.generate()
    message = b"synthetic migration compatibility"
    proof = signer.sign(message)
    signer.public_key().verify(proof, message)
    try:
        signer.public_key().verify(proof, message + b" changed")
    except InvalidSignature:
        tamper_rejected = True
    else:
        tamper_rejected = False
    measured = {"x25519_roundtrip": classical, "ml_kem_768_roundtrip": recovered,
                "ml_kem_wrong_key_no_match": wrong_key_no_match, "ml_dsa_65_signed_and_verified": True,
                "ml_dsa_65_modified_message_rejected": tamper_rejected}
    if not all(measured.values()):
        raise ValueError("Cryptographic primitive rehearsal failed")
    return {"checks": measured, "encapsulation_bytes": len(encapsulation), "signature_bytes": len(proof),
            "single_rehearsal_ms": round((perf_counter_ns() - start) / 1e6, 3),
            "scope": "library primitives; protocol and FIPS module validation pending"}


def plan(measured):
    inventory = []
    for system, purpose, current, impact, years, public, owner, budget in INVENTORY:
        migrate = purpose in {"key establishment", "signature"}
        priority = (impact * 2 + min(years, 10) + 3 * public) if migrate else 0
        inventory.append({
            "system": system, "owner": owner, "purpose": purpose, "current_algorithm": current,
            "mission_impact": impact, "sensitivity_years": years, "public_exposure": public,
            "priority_score": priority, "estimated_budget_usd": budget,
            "target": {"key establishment": "ML-KEM-768", "signature": "ML-DSA-65"}.get(purpose, "monitor"),
            "dependencies": ["client and vendor interoperability", "workload inventory and key inventory"]
                            if migrate else ["periodic key-policy and algorithm review"],
            "rollback": "Restore the previous approved configuration and log the temporary exception",
            "verified_deployment": False,
        })
    return {
        "scope": "fictional civilian federal portfolio, no national security systems",
        "sources": [MEMO, "https://csrc.nist.gov/pubs/fips/203/final", "https://csrc.nist.gov/pubs/fips/204/final"],
        "inventory": sorted(inventory, key=lambda row: (-row["priority_score"], row["system"])),
        "budget_usd": sum(row["estimated_budget_usd"] for row in inventory),
        "priority_method": "For modeled asymmetric dependencies: twice impact + sensitivity capped at ten years + three for public exposure",
        "roadmap": [
            {"window": "2026–27", "gate": "Reconcile cryptographic and application inventories"},
            {"window": "2027–28", "gate": "Pilot interoperable implementations with rollback criteria"},
            {"window": "2028–30", "gate": "Prioritize key establishment and validate client compatibility"},
            {"window": "2031", "gate": "Migrate prioritized signing and verify validation chains"},
        ],
        "measured_primitive_compatibility": measured,
        "actual_migrations": 0, "independent_acceptance": "pending",
    }
