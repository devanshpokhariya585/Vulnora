"""
Vulnora Academic Evaluation Runner:
Evaluates Precision, Recall, F1-Score, and Risk Score Drop on ground-truth labeled contracts.
Run from project root: python3 evaluation/run_evaluation.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path("backend").resolve()))

from app.analyzers.slither_runner import run_slither_analysis
from app.scoring.risk_engine import calculate_risk_score

GROUND_TRUTH = [
    ("contracts/vulnerable/VulnerableVault.sol", {"reentrancy-eth", "tx-origin", "unchecked-send", "missing-zero-check"}),
    ("contracts/vulnerable/LotteryTimestamp.sol", {"timestamp", "calls-loop"}),
    ("contracts/vulnerable/DelegateProxyBug.sol", {"controlled-delegatecall"}),
    ("contracts/secure/SecureVault.sol", set()),
]

def main():
    tp = fp = fn = 0
    print(f"{'Contract':<45} | {'Score':>5} | {'TP':>2} | {'FP':>2} | {'FN':>2}")
    print("-" * 72)

    for rel_path, expected in GROUND_TRUTH:
        code = Path(rel_path).read_text(encoding="utf-8")
        findings, engine = run_slither_analysis(code)
        score, grade, _ = calculate_risk_score(findings)
        detected = {f["detector"] for f in findings}

        c_tp = len(detected & expected)
        c_fp = len(detected - expected)
        c_fn = len(expected - detected)

        tp += c_tp
        fp += c_fp
        fn += c_fn
        print(f"{rel_path:<45} | {score:>5} | {c_tp:>2} | {c_fp:>2} | {c_fn:>2}")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    print("-" * 72)
    print(f"Precision: {precision:.3f} | Recall: {recall:.3f} | F1-Score: {f1:.3f}")

if __name__ == "__main__":
    main()
