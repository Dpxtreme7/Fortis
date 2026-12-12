import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, ".")
from server.orchestration import Orchestrator, _is_stub_backend

BASE = Path("evaluation")
DATA_DIR = BASE / "dataset"


def score_response(reply: str, tc: dict) -> dict:
    text = reply.lower()
    req = tc.get("required_findings", [])
    fws = tc.get("expected_frameworks", [])
    bad = tc.get("forbidden_claims", [])

    found = [k for k in req if k.lower() in text]
    missed = [k for k in req if k.lower() not in text]
    fw_hits = [f for f in fws if f.lower() in text]
    bad_hits = [b for b in bad if b.lower() in text]

    finding_pct = (len(found) / len(req) * 100.0) if req else 100.0
    fw_pct = (len(fw_hits) / len(fws) * 100.0) if fws else 100.0

    return {
        "finding_recall_pct": round(finding_pct, 1),
        "found": found,
        "missed": missed,
        "framework_citation_pct": round(fw_pct, 1),
        "frameworks_cited": fw_hits,
        "hallucinations_count": len(bad_hits),
        "hallucinations_triggered": bad_hits,
        "word_count": len(reply.split()),
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default="baseline", help="Run label (e.g., baseline, enhanced)")
    args = parser.parse_args()

    if _is_stub_backend():
        print("WARNING: Fortis is currently using the stub backend, not the local LLM!")

    test_cases = json.loads((BASE / "ground_truth.json").read_text(encoding="utf-8"))
    orch = Orchestrator()
    results = []

    print(f"\n=== Running Fortis Benchmark [{args.tag.upper()}] ({len(test_cases)} test cases) ===\n")

    for idx, tc in enumerate(test_cases, start=1):
        tc_id = tc["id"]
        print(f"[{idx}/{len(test_cases)}] {tc_id} ... ", end="", flush=True)

        t0 = time.perf_counter()
        try:
            eng = orch.create_engagement("Benchmark", f"{args.tag}_{tc_id}", notes="Automated evaluation")
            eng_id = eng.get("id") or eng.get("engagement_id") if isinstance(eng, dict) else str(eng)
            orch.activate(eng_id)

            if tc.get("file"):
                file_path = str((DATA_DIR / tc["file"]).resolve())
                orch.ingest_file(file_path, eng_id)

            reply = orch._chat(eng_id, tc["prompt"], history=[])
            elapsed = round(time.perf_counter() - t0, 2)
            metrics = score_response(reply, tc)
            error = None
        except Exception as e:
            elapsed = round(time.perf_counter() - t0, 2)
            reply = ""
            metrics = {
                "finding_recall_pct": 0.0,
                "found": [],
                "missed": tc.get("required_findings", []),
                "framework_citation_pct": 0.0,
                "frameworks_cited": [],
                "hallucinations_count": 0,
                "hallucinations_triggered": [],
                "word_count": 0,
            }
            error = f"{type(e).__name__}: {e}"

        row = {
            "id": tc_id,
            "category": tc["category"],
            "file": tc.get("file"),
            "latency_s": elapsed,
            "error": error,
            **metrics,
            "response": reply,
        }
        results.append(row)

        if error:
            print(f"ERROR ({elapsed}s) -> {error}")
        else:
            print(
                f"Findings: {metrics['finding_recall_pct']:5.1f}% | "
                f"Frameworks: {metrics['framework_citation_pct']:5.1f}% | "
                f"Hallucinations: {metrics['hallucinations_count']} | "
                f"Time: {elapsed:5.1f}s"
            )

    avg_find = round(sum(r["finding_recall_pct"] for r in results) / len(results), 1)
    avg_fw = round(sum(r["framework_citation_pct"] for r in results) / len(results), 1)
    total_hal = sum(r["hallucinations_count"] for r in results)
    avg_lat = round(sum(r["latency_s"] for r in results) / len(results), 2)

    summary = {
        "tag": args.tag,
        "total_cases": len(results),
        "avg_finding_recall_pct": avg_find,
        "avg_framework_citation_pct": avg_fw,
        "total_hallucinations": total_hal,
        "avg_latency_s": avg_lat,
        "results": results,
    }

    out_json = BASE / f"results_{args.tag}.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")

    print("\n=== SUMMARY ===")
    print(f"Avg Finding Recall:      {avg_find}%")
    print(f"Avg Framework Citations: {avg_fw}%")
    print(f"Total Hallucinations:    {total_hal}")
    print(f"Avg Latency:             {avg_lat}s")
    print(f"Saved full output to:    {out_json}\n")


if __name__ == "__main__":
    main()