"""Detached fixture signatures. The verifier receives a trusted key separately."""
import json
from hashlib import sha256

from app.workflow import digest


def payload(context, document):
    return json.dumps({"context": context, "sha256": digest(document)},
                      sort_keys=True, separators=(",", ":")).encode()


def signature(private, context, document):
    return private.sign(payload(context, document)).hex()


def verify(public, context, document, proof):
    public.verify(bytes.fromhex(proof), payload(context, document))


def key_id(public):
    return sha256(public.public_bytes_raw()).hexdigest()
