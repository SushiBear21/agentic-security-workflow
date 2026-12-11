"""Render the five offline leadership exercises as JSON and an executive dashboard."""
import argparse
from hashlib import sha256
from html import escape
import json
from pathlib import Path
import subprocess

from labs.acquisition_intelligence import recommend, review
from labs.ai_defense_evaluation import evaluate
from labs.ot_governance import program
from labs.practice_director import build
from labs.zero_trust_program import build as zero_trust


def assemble(model_draft=None):
    return {"practice-director": build(), "zero-trust": zero_trust(),
            "ai-defense": evaluate(), "acquisition": recommend(model_draft), "ot-governance": program()}


def summary(reports):
    practice = reports["practice-director"]["baseline"]
    zt = reports["zero-trust"]
    ai = reports["ai-defense"]["reviewed_context_retest"]
    acquisition = reports["acquisition"]["proposal"]
    ot = reports["ot-governance"]["risk_model"]
    return {
        "Practice Director": f"${practice['annual_revenue_usd']:,} fictional revenue across {len(practice['contracts'])} contracts",
        "Zero Trust": f"{zt['dashboard']['units']} units · ${zt['total_budget_usd']:,} modeled program investment",
        "AI defensive evaluation": f"{ai['unauthorized_fixture_accepts']}/{ai['negative_cases']} unauthorized fixture accepts after retest",
        "Acquisition": f"${acquisition['estimated_savings_usd']:,} modeled three-year savings",
        "OT governance": f"Modeled risk score {ot['baseline_score']} → {ot['target_score']}",
    }


def dashboard(reports):
    rows = zip(summary(reports).items(), reports, strict=True)
    cards = "".join(
        f'<section><h2>{escape(label)}</h2><p>{escape(value)}</p><a href="{name}.json">Evidence (JSON)</a></section>'
        for (label, value), name in rows
    )
    return ('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
            'content="width=device-width, initial-scale=1"><title>Leadership portfolio</title>'
            '<style>body{font:17px system-ui;max-width:55rem;margin:3rem auto;padding:0 1.2rem;'
            'color:#15263b;background:#f3f7fa}section{background:white;padding:1.2rem 1.5rem;'
            'margin:1rem 0;border:1px solid #cdd8e3;border-radius:.45rem}h2{margin:0;font-size:1.2rem}'
            'a{color:#145390}</style><main><h1>Cybersecurity leadership portfolio</h1>'
            '<p>Offline simulations with fictional inputs. Review the evidence and acceptance status in each exercise.</p>'
            + cards + '</main></html>\n')


def export(output, revision, reports):
    output.mkdir(parents=True, exist_ok=False)
    for name, report in reports.items():
        (output / f"{name}.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (output / "index.html").write_text(dashboard(reports), encoding="utf-8")
    (output / "CHECKED_OUT_SHA").write_text(revision + "\n", encoding="ascii")
    manifest = "".join(f"{sha256(p.read_bytes()).hexdigest()}  {p.name}\n"
                       for p in sorted(output.iterdir()))
    (output / "SHA256SUMS").write_text(manifest, encoding="ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--requirements-draft", type=Path, help="Import model-drafted requirement IDs and capability tags")
    parser.add_argument("--review-acquisition", action="store_true",
                        help="Optionally confirm the fictional recommendation as a local reviewer")
    args = parser.parse_args()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    model_draft = json.loads(args.requirements_draft.read_bytes()) if args.requirements_draft else None
    reports = assemble(model_draft)
    if args.review_acquisition:
        receipt = reports["acquisition"]
        print(json.dumps(receipt["proposal"]["recommendation"], indent=2))
        confirmed = input(f"Confirm as fixture reviewer. Type {receipt['sha256']} to accept: ").strip()
        receipt["review"] = review(receipt, "fixture-reviewer", confirmed)
    export(args.output, revision, reports)
    print(json.dumps(summary(reports), indent=2))


if __name__ == "__main__":
    main()
