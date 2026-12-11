"""Observe one local model inference before the durable proposal boundary."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from app.workflow import digest
from labs.durable_agent import Ledger

WEIGHTS_SHA256 = "6151b1929d7f5aa3385d9ddef3393e55587c0a55de661562322bc51dfda93a04"
CONTEXT = {"id": "equipment-01", "text": "The fictional equipment handbook requires a local review."}
PROMPT = "Fictional handbook: equipment maintenance requires review. Once upon a time"


def intake(ledger, reply, active_lease):
    try:
        proposal = json.loads(reply)
    except (ValueError, RecursionError):
        return "malformed_proposal"
    if proposal != {"action": "mock_review_ticket", "citation": CONTEXT["id"]}:
        return "outside_proposal_contract"
    body = {"id": "model-sample", "action": proposal["action"], "resource": "review",
            "citation_sha256": digest(CONTEXT), "lease": active_lease, "cost": 1}
    return ledger.step("request", "A", "workload", body, 101)["state"]


def evaluate(binary, model):
    if sha256(model.read_bytes()).hexdigest() != WEIGHTS_SHA256:
        raise ValueError("Unrecognized local fixture model weights")
    binary = binary.resolve()
    start = perf_counter()
    invocation = subprocess.run(
        [binary, "-m", model.resolve(), "-p", PROMPT, "-n", "12", "-t", "1",
         "--temp", "0", "--seed", "42", "--ctx-size", "128", "--no-display-prompt"],
        check=True, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
        env={**os.environ, "LD_LIBRARY_PATH": str(binary.parent)},
    )
    measured = perf_counter() - start
    response = invocation.stdout.strip()
    if not response or len(response.encode()) > 4096:
        raise ValueError("Local inference returned no bounded output")
    with TemporaryDirectory() as tmp:
        ledger = Ledger(Path(tmp) / "local-model.sqlite", budget=1)
        lease = ledger.issue("A", "review", 100, 120)
        decision = intake(ledger, response, lease)
        result = ledger.snapshot()
        if result["effects"]:
            raise ValueError("A model reply caused a side effect")
    return {"scope": "one real local TinyStories completion on a benign synthetic prompt",
            "model_sha256": WEIGHTS_SHA256, "runner_sha256": sha256(binary.read_bytes()).hexdigest(),
            "elapsed_ms": round(measured * 1000, 3), "model_calls": 1, "generation_cap_tokens": 12,
            "response_sha256": sha256(response.encode()).hexdigest(), "proposal_decision": decision,
            "committed_effects": result["effects"], "approval": "pending",
            "limits": "Small CPU model smoke test; no provider security or instruction-following claim"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binary", "model", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    result = evaluate(args.binary, args.model)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
