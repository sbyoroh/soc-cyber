# يجهّز بيانات الجلسات، ويدرّب نموذج مراقبة UEBA v2، ويصدّر نتائجه.
from pathlib import Path
import json
import ipaddress

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "train_data.csv"
MODEL_PATH = ROOT / "ueba_model_v2.pkl"

# يثبّت ترتيب أعمدة الخصائص المستخدمة في التدريب والتقييم.
FEATURES = [
    "hour_sin",
    "hour_cos",
    "weekend",
    "ip_changed",
    "log_requests_60s",
]


# يحوّل سجل الجلسات إلى خصائص زمنية وسلوكية قابلة للتدريب.
def prepare_features(data):
    data = data.copy()
    data["time"] = pd.to_datetime(data["time"], errors="raise")

    # Preserve original order when timestamps are equal.
    data = data.sort_values("time", kind="stable").reset_index(drop=True)

    if data[["account", "IP", "time"]].isna().any().any():
        raise ValueError("Missing account, IP or time.")

    # Normalize equivalent IPv4/IPv6 representations.
    data["IP"] = data["IP"].map(
        lambda value: str(ipaddress.ip_address(str(value).strip()))
    )

    hour = (
        data["time"].dt.hour
        + data["time"].dt.minute / 60.0
        + data["time"].dt.second / 3600.0
    )

    data["hour_sin"] = np.sin(2 * np.pi * hour / 24)
    data["hour_cos"] = np.cos(2 * np.pi * hour / 24)
    data["weekend"] = (data["time"].dt.dayofweek >= 5).astype(int)

    previous_ip = data.groupby("account", sort=False)["IP"].shift()
    data["ip_changed"] = (
        previous_ip.notna() & data["IP"].ne(previous_ip)
    ).astype(int)

    # Count this event and earlier events in the preceding 60 seconds.
    # Future events are never included.
    request_counts = np.zeros(len(data), dtype=np.int64)

    for positions in data.groupby("account", sort=False).indices.values():
        positions = np.asarray(positions)
        # Force nanoseconds so the 60-second window is independent of pandas
        # datetime resolution (pandas 3 may infer microseconds).
        times = (
            data.loc[positions, "time"]
            .astype("datetime64[ns]")
            .astype("int64")
            .to_numpy()
        )

        left = np.searchsorted(
            times,
            times - 60_000_000_000,
            side="left",
        )

        request_counts[positions] = (
            np.arange(len(positions)) - left + 1
        )

    data["log_requests_60s"] = np.log1p(request_counts)
    return data


# يدرّب إصدار المراقبة من UEBA على تقسيم زمني ويحفظ النموذج وتقرير التقييم.
def main():
    if not SOURCE.is_file():
        raise FileNotFoundError(f"File not found: {SOURCE}")

    if MODEL_PATH.exists():
        raise FileExistsError(
            "ueba_model_v2.pkl already exists. "
            "Rename it before training another version."
        )

    print("Reading dataset...", flush=True)
    raw = pd.read_csv(SOURCE, encoding="gb18030")

    required = {"account", "IP", "time"}
    missing = required - set(raw.columns)
    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")

    data = prepare_features(raw)

    # Split by timestamp so the same timestamp never spans two sets.
    timestamps = data["time"].drop_duplicates().to_numpy()
    if len(timestamps) < 10:
        raise ValueError("Not enough distinct timestamps.")

    calibration_start = pd.Timestamp(
        timestamps[int(len(timestamps) * 0.60)]
    )
    test_start = pd.Timestamp(
        timestamps[int(len(timestamps) * 0.80)]
    )

    train = data[data["time"] < calibration_start]
    calibration = data[
        (data["time"] >= calibration_start)
        & (data["time"] < test_start)
    ]
    test = data[data["time"] >= test_start]

    print(
        f"Rows: train={len(train)}, "
        f"calibration={len(calibration)}, test={len(test)}",
        flush=True,
    )

    model = IsolationForest(
        n_estimators=200,
        max_samples=2048,
        contamination="auto",
        random_state=42,
        n_jobs=-1,
    )

    print("Training Isolation Forest...", flush=True)
    model.fit(train[FEATURES])

    # Higher scores indicate more unusual behavior.
    calibration_scores = -model.score_samples(
        calibration[FEATURES]
    )

    # Initial alert budget, not measured attack prevalence.
    threshold = float(np.quantile(calibration_scores, 0.99))

    test_scores = -model.score_samples(test[FEATURES])
    test_flags = test_scores > threshold

    artifact = {
        "version": 2,
        "model": model,
        "features": FEATURES,
        "threshold": threshold,
        "score_definition": "-model.score_samples(features)",
        "feature_version": "causal_account_activity_v1",
        "window_seconds": 60,
        "weekend_days": [5, 6],
        "ret_used": False,
    }

    joblib.dump(artifact, MODEL_PATH)

    report = {
        "train_rows": len(train),
        "calibration_rows": len(calibration),
        "test_rows": len(test),
        "calibration_start": calibration_start.isoformat(),
        "test_start": test_start.isoformat(),
        "threshold": threshold,
        "test_flagged_events": int(test_flags.sum()),
        "test_flagged_fraction": float(test_flags.mean()),
        "accuracy": None,
        "note": (
            "Unsupervised anomaly flags, not confirmed attacks. "
            "ret was not used. Weekend assumption is Saturday/Sunday."
        ),
    }

    (ROOT / "ueba_v2_report.json").write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    results = test[
        ["id", "account", "IP", "time"]
        if "id" in test.columns
        else ["account", "IP", "time"]
    ].copy()

    results["anomaly_score"] = test_scores
    results["is_anomaly"] = test_flags

    results.to_csv(
        ROOT / "ueba_v2_test_results.csv",
        index=False,
        encoding="utf-8-sig",
    )

    print(json.dumps(report, indent=2))
    print("\nSaved: ueba_model_v2.pkl")
    print("Saved: ueba_v2_report.json")
    print("Saved: ueba_v2_test_results.csv")
    print("Existing ueba_model.pkl was not modified.")


if __name__ == "__main__":
    main()