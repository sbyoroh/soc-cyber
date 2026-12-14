"""Train the lightweight XGBoost network model without duplicate-group leakage."""
import argparse
import json
import pickle
from pathlib import Path

import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import GroupShuffleSplit
from xgboost import XGBClassifier

ROOT = Path(__file__).resolve().parent
FEATURES = ["spkts", "sbytes", "rate"]
SEED = 42


def split_groups(frame, test_size=0.2, seed=SEED):
    """Hold out whole feature groups so duplicate rows never cross the split."""
    features = frame[FEATURES]
    labels = frame["label"]
    groups = pd.util.hash_pandas_object(features, index=False).to_numpy()
    split = GroupShuffleSplit(
        n_splits=1,
        test_size=test_size,
        random_state=seed,
    )
    train_index, test_index = next(split.split(features, labels, groups))
    if set(groups[train_index]).intersection(groups[test_index]):
        raise RuntimeError("Feature groups leaked across the train/test split.")
    return frame.iloc[train_index], frame.iloc[test_index]


def evaluate(model, test):
    features = test[FEATURES]
    labels = test["label"]
    scores = model.predict_proba(features)[:, 1]
    predicted = scores >= 0.5
    tn, fp, fn, tp = map(
        int,
        confusion_matrix(labels, predicted, labels=[0, 1]).ravel(),
    )
    benign = fp + tn
    return {
        "accuracy": accuracy_score(labels, predicted),
        "precision": precision_score(labels, predicted, zero_division=0),
        "recall": recall_score(labels, predicted, zero_division=0),
        "f1": f1_score(labels, predicted, zero_division=0),
        "false_positive_rate": fp / benign if benign else 0.0,
        "roc_auc": roc_auc_score(labels, scores),
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "true_positive": tp,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset",
        default="UNSW_NB15_training-set.csv",
    )
    parser.add_argument("--output", default="xgb_model_light.pkl")
    parser.add_argument("--seed", type=int, default=SEED)
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace the output file if it already exists.",
    )
    args = parser.parse_args()

    dataset = Path(args.dataset)
    if not dataset.is_absolute():
        dataset = ROOT / dataset
    output = Path(args.output)
    if not output.is_absolute():
        output = ROOT / output
    if output.exists() and not args.overwrite:
        raise SystemExit(
            f"{output.name} already exists. Pass --overwrite to replace it."
        )

    frame = pd.read_csv(dataset, usecols=[*FEATURES, "label"])
    if not frame[FEATURES].apply(pd.to_numeric, errors="coerce").notna().all().all():
        raise SystemExit("Dataset features must be numeric.")
    if set(frame["label"].unique()) != {0, 1}:
        raise SystemExit("Expected binary labels 0 and 1.")

    train, test = split_groups(frame, seed=args.seed)
    print(
        f"Training rows: {len(train):,} | held-out rows: {len(test):,} "
        "(grouped by identical features)"
    )

    model = XGBClassifier(
        n_estimators=100,
        eval_metric="logloss",
        random_state=args.seed,
        n_jobs=2,
        tree_method="hist",
    )
    model.fit(train[FEATURES], train["label"])

    metrics = evaluate(model, test)
    metrics.update({
        "dataset": dataset.name,
        "seed": args.seed,
        "split": "GroupShuffleSplit (20% of unique feature groups held out)",
        "train_rows": len(train),
        "test_rows": len(test),
    })
    print(json.dumps(metrics, indent=2))

    with output.open("wb") as handle:
        pickle.dump(model, handle)
    print(f"Model saved to {output.name}")


if __name__ == "__main__":
    main()
