# يقارن مؤشرات إصدارَي UEBA ويكتب ملفات تعين على قراءة الفروق.
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from train_ueba_v2 import prepare_features, FEATURES


ROOT = Path(__file__).resolve().parent


# يقارن إصدارَي تقييم السلوك على بيانات الاختبار ويصدّر ملخص المقارنة.
def main():
    print("Reading and preparing data...", flush=True)

    raw = pd.read_csv(
        ROOT / "train_data.csv",
        encoding="gb18030",
    )
    data = prepare_features(raw)

    timestamps = data["time"].drop_duplicates().to_numpy()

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

    variants = {
        "Current features": FEATURES,
        "Without weekend": [
            name for name in FEATURES
            if name != "weekend"
        ],
        "Without time features": [
            "ip_changed",
            "log_requests_60s",
        ],
    }

    summaries = []
    hourly_reports = []

    for name, columns in variants.items():
        print(f"Training: {name}", flush=True)

        model = IsolationForest(
            n_estimators=200,
            max_samples=2048,
            contamination="auto",
            random_state=42,
            n_jobs=-1,
        )
        model.fit(train[columns])

        calibration_scores = -model.score_samples(
            calibration[columns]
        )
        threshold = float(
            np.quantile(calibration_scores, 0.99)
        )

        scores = -model.score_samples(test[columns])
        flags = scores > threshold

        results = pd.DataFrame({
            "hour": test["time"].dt.hour.to_numpy(),
            "weekend": (
                test["time"].dt.dayofweek >= 5
            ).to_numpy(),
            "flag": flags,
        })

        # يحسب نسبة الحالات التي أعطت النتيجة المطلوبة ضمن المجموعة المحددة.
        def rate(mask):
            selected = results.loc[mask, "flag"]

            if selected.empty:
                return None

            return round(
                float(selected.mean()) * 100,
                3,
            )

        summaries.append({
            "Variant": name,
            "Test rows": len(test),
            "Flagged": int(flags.sum()),
            "Flagged %": round(
                float(flags.mean()) * 100,
                3,
            ),
            "Sat/Sun flagged %": rate(
                results["weekend"]
            ),
            "Other days flagged %": rate(
                ~results["weekend"]
            ),
            "Threshold": threshold,
        })

        hourly = (
            results.groupby("hour")["flag"]
            .agg(events="size", flagged="sum")
            .reset_index()
        )

        hourly["flagged_percent"] = (
            hourly["flagged"] / hourly["events"] * 100
        ).round(3)

        hourly.insert(0, "variant", name)
        hourly_reports.append(hourly)

    summary = pd.DataFrame(summaries)

    hourly = pd.concat(
        hourly_reports,
        ignore_index=True,
    )

    summary.to_csv(
        ROOT / "ueba_comparison_summary.csv",
        index=False,
        encoding="utf-8-sig",
    )

    hourly.to_csv(
        ROOT / "ueba_comparison_hourly.csv",
        index=False,
        encoding="utf-8-sig",
    )

    print("\nCOMPARISON")
    print(summary.to_string(index=False))

    print("\nSaved: ueba_comparison_summary.csv")
    print("Saved: ueba_comparison_hourly.csv")

    print(
        "No model files or gateway settings were changed."
    )
    print(
        "Alert rates are not detection accuracy."
    )


if __name__ == "__main__":
    main()