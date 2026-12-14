"""Offline benchmark for SentinelX network detection; does not deploy a model."""
import hashlib
import json
from pathlib import Path
import sys
from time import perf_counter

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score, average_precision_score, confusion_matrix, f1_score,
    precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier, __version__ as xgboost_version

ROOT = Path(__file__).resolve().parent
FEATURES = ["spkts", "sbytes", "rate"]
SEED = 42


def run():
    # نفس البيانات والخصائص والتقسيم للنموذجين. لا تُستخدم بيانات الاختبار أثناء التدريب.
    sys.path.insert(0, str(ROOT / ".sentinelx_eval_deps"))
    import lightgbm as lgb

    source = ROOT / "UNSW_NB15_training-set.csv"
    data = pd.read_csv(source, usecols=[*FEATURES, "label"])
    x = data[FEATURES]
    y = data["label"]
    if not np.isfinite(x.to_numpy()).all() or set(y.unique()) != {0, 1}:
        raise ValueError("Expected finite network features and binary labels.")

    # تجميع الصفوف المتطابقة بالخصائص فقط يمنع تكرارها عبر مجموعتي التدريب والاختبار.
    groups = pd.util.hash_pandas_object(x, index=False).to_numpy()
    split = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=SEED)
    ti, vi = next(split.split(x, y, groups))
    assert not set(groups[ti]).intersection(groups[vi])
    assert set(y.iloc[ti].unique()) == set(y.iloc[vi].unique()) == {0, 1}
    x_train, x_test = x.iloc[ti], x.iloc[vi]
    y_train, y_test = y.iloc[ti], y.iloc[vi]

    models = {
        "XGBoost": XGBClassifier(n_estimators=100, eval_metric="logloss", random_state=SEED, n_jobs=2, tree_method="hist"),
        "LightGBM": lgb.LGBMClassifier(n_estimators=100, random_state=SEED, n_jobs=2, verbosity=-1),
    }
    results = {}
    for name, model in models.items():
        start = perf_counter()
        model.fit(x_train, y_train)
        training_seconds = perf_counter() - start
        scores = model.predict_proba(x_test)[:, 1]
        predicted = scores > 0.5
        tn, fp, fn, tp = map(int, confusion_matrix(y_test, predicted, labels=[0, 1]).ravel())
        results[name] = {
            "accuracy": accuracy_score(y_test, predicted),
            "precision": precision_score(y_test, predicted, zero_division=0),
            "recall": recall_score(y_test, predicted, zero_division=0),
            "f1": f1_score(y_test, predicted, zero_division=0),
            "false_positive_rate": fp / (fp + tn),
            "roc_auc": roc_auc_score(y_test, scores),
            "average_precision": average_precision_score(y_test, scores),
            "true_negative": tn, "false_positive": fp,
            "false_negative": fn, "true_positive": tp,
            "training_seconds": round(training_seconds, 3),
        }
        print(f"{name}: F1={results[name]['f1']:.4f}; recall={results[name]['recall']:.4f}; false alarms={fp}/{fp+tn}", flush=True)

    output = ROOT / "sentinelx_model_evaluation"
    output.mkdir(exist_ok=True)
    models["LightGBM"].booster_.save_model(str(output / "lightgbm_benchmark.txt"))
    models["XGBoost"].save_model(output / "xgboost_benchmark.json")
    fingerprint = hashlib.sha256(source.read_bytes()).hexdigest()
    report = {
        "dataset": source.name, "dataset_sha256": fingerprint, "seed": SEED,
        "split": "GroupShuffleSplit (20% of unique feature groups held out)",
        "features": FEATURES, "decision_threshold": 0.5,
        "train_rows": len(ti), "test_rows": len(vi),
        "test_benign": int((y_test == 0).sum()), "test_attack": int((y_test == 1).sum()),
        "versions": {"xgboost": xgboost_version, "lightgbm": lgb.__version__},
        "models": results,
    }
    report_path = output / "comparison.json"
    report_path.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    print(report_path.name, flush=True)


if __name__ == "__main__":
    run()

