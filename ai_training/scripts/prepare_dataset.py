"""
Vulnora Dataset Preparation Pipeline:
1. Loads raw JSONL security examples.
2. Strips comment lines that might leak vulnerability labels.
3. Deduplicates contracts using normalized SHA-256 hashes.
4. Splits cleanly into train/val/test sets without data leakage.
"""
import hashlib
import json
import random
import re
from pathlib import Path

RAW_PATH = Path("ai_training/datasets/sample_solidity_security.jsonl")
OUT_DIR = Path("ai_training/datasets/processed")

def strip_comments(code: str) -> str:
    code = re.sub(r"//.*", "", code)
    code = re.sub(r"/\*.*?\*/", "", code, flags=re.DOTALL)
    return code.strip()

def normalize_hash(code: str) -> str:
    normalized = re.sub(r"\s+", "", code)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

def main():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    seen_hashes = set()
    cleaned = []

    with RAW_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            item = json.loads(line)
            clean_code = strip_comments(item["input"])
            code_hash = normalize_hash(clean_code)
            if code_hash in seen_hashes:
                continue
            seen_hashes.add(code_hash)
            item["input"] = clean_code
            cleaned.append(item)

    random.seed(42)
    random.shuffle(cleaned)

    n = len(cleaned)
    n_train = max(1, int(n * 0.8))
    n_val = max(1, int(n * 0.1)) if n > 2 else 0

    splits = {
        "train.jsonl": cleaned[:n_train],
        "val.jsonl": cleaned[n_train:n_train + n_val],
        "test.jsonl": cleaned[n_train + n_val:],
    }

    for fname, rows in splits.items():
        with (OUT_DIR / fname).open("w", encoding="utf-8") as out:
            for r in rows:
                out.write(json.dumps(r) + "\n")
        print(f"Wrote {len(rows)} records to {OUT_DIR / fname}")

if __name__ == "__main__":
    main()
