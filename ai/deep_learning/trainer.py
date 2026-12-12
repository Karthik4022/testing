"""Train + export the deep learning models (CPU, seconds not hours).

Outputs (ai/models/deep_learning/):
  autoencoder.onnx / autoencoder.int8.onnx + autoencoder.threshold.json
  behavior_lstm.onnx + metadata
  error_net.onnx + metadata

The autoencoder is trained on *benign* HTTP feature windows only; reconstruction
error above the calibrated 95th percentile marks an anomalous window. The LSTM
is trained on synthetic sequences derived from the HTTP classifier dataset.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch
from torch import nn

from ai.deep_learning.models import (
    BehaviorLSTM,
    ErrorSignatureNet,
    SequenceAutoencoder,
    export_onnx,
    quantize_dynamic,
)
from ai.ml.features import FEATURE_NAMES_HTTP
from ai.ml.synthetic_data import generate_http_traffic_dataset

OUT_DIR = Path(__file__).resolve().parents[1] / "models" / "deep_learning"
SEED = 1729
WINDOW = 8


def _set_seed() -> None:
    torch.manual_seed(SEED)
    np.random.seed(SEED)


def train_autoencoder(epochs: int = 60) -> dict:
    _set_seed()
    data = generate_http_traffic_dataset(n_samples=6000, seed=SEED)
    benign = data[data["label"] == 0][FEATURE_NAMES_HTTP].to_numpy(dtype=np.float32)
    suspicious = data[data["label"] == 1][FEATURE_NAMES_HTTP].to_numpy(dtype=np.float32)
    mean = benign.mean(axis=0)
    std = benign.std(axis=0) + 1e-6
    normalised_benign = (benign - mean) / std
    normalised_suspicious = (suspicious - mean) / std

    model = SequenceAutoencoder(input_dim=len(FEATURE_NAMES_HTTP), latent=8)
    optimiser = torch.optim.Adam(model.parameters(), lr=1e-3)
    loss_fn = nn.MSELoss()
    tensor = torch.from_numpy(normalised_benign)
    losses = []
    for _ in range(epochs):
        model.train()
        perm = torch.randperm(tensor.shape[0])
        total = 0.0
        for start in range(0, tensor.shape[0], 256):
            batch = tensor[perm[start : start + 256]]
            optimiser.zero_grad()
            reconstruction = model(batch)
            loss = loss_fn(reconstruction, batch)
            loss.backward()
            optimiser.step()
            total += float(loss.item()) * batch.shape[0]
        losses.append(total / tensor.shape[0])
    model.eval()
    with torch.no_grad():
        benign_errors = ((model(tensor) - tensor) ** 2).mean(dim=1).numpy()
        sus_tensor = torch.from_numpy(normalised_suspicious)
        suspicious_errors = ((model(sus_tensor) - sus_tensor) ** 2).mean(dim=1).numpy()
    threshold = float(np.quantile(benign_errors, 0.95))
    detection_rate = float((suspicious_errors > threshold).mean())
    false_positive_rate = float((benign_errors > threshold).mean())
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    onnx_path = export_onnx(model, OUT_DIR / "autoencoder.onnx", (1, len(FEATURE_NAMES_HTTP)))
    quantized = quantize_dynamic(onnx_path)
    metadata = {
        "name": "http_anomaly_autoencoder",
        "type": "autoencoder",
        "features": FEATURE_NAMES_HTTP,
        "window": 1,
        "threshold": threshold,
        "scaler": {"mean": mean.tolist(), "std": std.tolist()},
        "metrics": {
            "final_train_loss": round(losses[-1], 6),
            "threshold_p95": round(threshold, 6),
            "suspicious_detection_rate": round(detection_rate, 4),
            "benign_false_positive_rate": round(false_positive_rate, 4),
        },
        "onnx": onnx_path.name,
        "onnx_int8": quantized.name if quantized else None,
        "trained_at": datetime.now(tz=timezone.utc).isoformat(),
        "dataset": "seeded synthetic benign traffic (ai/ml/synthetic_data.py)",
        "notes": "Scores are advisory anomaly signals; the validation engine decides findings.",
        "limitations": (
            "Trained on synthetic traffic: false-positive rate on real websites is unknown. In the "
            "application the anomaly score is a display-only advisory and cannot raise or suppress findings "
            "on its own."
        ),
    }
    (OUT_DIR / "autoencoder.metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def train_lstm(epochs: int = 25) -> dict:
    _set_seed()
    data = generate_http_traffic_dataset(n_samples=4000, seed=SEED + 1)
    features = data[FEATURE_NAMES_HTTP].to_numpy(dtype=np.float32)
    labels = data["label"].to_numpy(dtype=np.int64)
    mean = features.mean(axis=0)
    std = features.std(axis=0) + 1e-6
    features = (features - mean) / std

    sequences, targets = [], []
    for i in range(len(features) - WINDOW):
        sequences.append(features[i : i + WINDOW])
        targets.append(int(labels[i + WINDOW - 1]))
    X = torch.from_numpy(np.stack(sequences))
    y = torch.from_numpy(np.asarray(targets))
    split = int(len(X) * 0.8)
    model = BehaviorLSTM(input_dim=len(FEATURE_NAMES_HTTP), hidden=24, num_classes=2)
    optimiser = torch.optim.Adam(model.parameters(), lr=2e-3)
    loss_fn = nn.CrossEntropyLoss()
    for _ in range(epochs):
        model.train()
        perm = torch.randperm(split)
        for start in range(0, split, 128):
            idx = perm[start : start + 128]
            optimiser.zero_grad()
            out = model(X[idx])
            loss = loss_fn(out, y[idx])
            loss.backward()
            optimiser.step()
    model.eval()
    with torch.no_grad():
        logits = model(X[split:])
        predictions = logits.argmax(dim=1)
        accuracy = float((predictions == y[split:]).float().mean())
        tp = float(((predictions == 1) & (y[split:] == 1)).sum())
        fp = float(((predictions == 1) & (y[split:] == 0)).sum())
        fn = float(((predictions == 0) & (y[split:] == 1)).sum())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    onnx_path = export_onnx(model, OUT_DIR / "behavior_lstm.onnx", (1, WINDOW, len(FEATURE_NAMES_HTTP)))
    metadata = {
        "name": "behavior_lstm",
        "type": "lstm",
        "features": FEATURE_NAMES_HTTP,
        "window": WINDOW,
        "classes": ["benign", "suspicious"],
        "scaler": {"mean": mean.tolist(), "std": std.tolist()},
        "metrics": {
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "parameters": sum(p.numel() for p in model.parameters()),
        },
        "trained_at": datetime.now(tz=timezone.utc).isoformat(),
        "dataset": "seeded synthetic request sequences",
        "onnx": onnx_path.name,
        "limitations": "Synthetic training data; accuracy on real traffic is expected to be lower.",
    }
    (OUT_DIR / "behavior_lstm.metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def train_error_net(epochs: int = 40) -> dict:
    _set_seed()
    from ai.ml.synthetic_data import generate_error_pattern_dataset

    frame = generate_error_pattern_dataset(n_samples=4000, seed=SEED + 2)
    feature_cols = [c for c in frame.columns if c != "label"]
    classes = sorted(frame["label"].unique().tolist())
    features = frame[feature_cols].to_numpy(dtype=np.float32)
    mean = features.mean(axis=0)
    std = features.std(axis=0) + 1e-6
    features = (features - mean) / std
    labels = np.asarray([classes.index(v) for v in frame["label"].tolist()], dtype=np.int64)
    X = torch.from_numpy(features)
    y = torch.from_numpy(labels)
    split = int(len(X) * 0.8)
    model = ErrorSignatureNet(input_dim=len(feature_cols), num_classes=len(classes))
    optimiser = torch.optim.Adam(model.parameters(), lr=1e-2)
    loss_fn = nn.CrossEntropyLoss()
    for _ in range(epochs):
        model.train()
        optimiser.zero_grad()
        loss = loss_fn(model(X[:split]), y[:split])
        loss.backward()
        optimiser.step()
    model.eval()
    with torch.no_grad():
        predictions = model(X[split:]).argmax(dim=1)
        accuracy = float((predictions == y[split:]).float().mean())
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    onnx_path = export_onnx(model, OUT_DIR / "error_net.onnx", (1, len(feature_cols)))
    metadata = {
        "name": "error_signature_net",
        "type": "mlp",
        "features": feature_cols,
        "classes": classes,
        "scaler": {"mean": mean.tolist(), "std": std.tolist()},
        "metrics": {"accuracy": round(accuracy, 4), "final_loss": round(float(loss.item()), 6)},
        "trained_at": datetime.now(tz=timezone.utc).isoformat(),
        "dataset": "seeded synthetic error patterns",
        "onnx": onnx_path.name,
        "limitations": "Synthetic training data; per-class confidence varies.",
    }
    (OUT_DIR / "error_net.metadata.json").write_text(json.dumps(metadata, indent=2), encoding="utf-8")
    return metadata


def train_all() -> dict:
    results = {
        "autoencoder": train_autoencoder(),
        "behavior_lstm": train_lstm(),
        "error_net": train_error_net(),
    }
    (OUT_DIR / "training_summary.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


if __name__ == "__main__":
    print(json.dumps(train_all(), indent=2)[:3000])
