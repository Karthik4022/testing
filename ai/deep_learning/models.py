"""Small CPU-friendly PyTorch models and their PyTorch->ONNX export.

* SequenceWindowAE  : autoencoder over fixed-size HTTP feature windows (anomaly detection)
* BehaviorLSTM      : tiny LSTM sequence classifier for suspicious behaviour
* ErrorSignatureNet : feedforward classifier over error-signature features

All models are deliberately small (< 25k parameters) so CPU inference is
milliseconds and training converges in seconds on 4 vCPU.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import torch
from torch import nn


class SequenceAutoencoder(nn.Module):
    def __init__(self, input_dim: int, latent: int = 8) -> None:
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 32), nn.ReLU(), nn.Linear(32, latent), nn.ReLU()
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent, 32), nn.ReLU(), nn.Linear(32, input_dim)
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class BehaviorLSTM(nn.Module):
    def __init__(self, input_dim: int, hidden: int = 24, num_classes: int = 2) -> None:
        super().__init__()
        self.lstm = nn.LSTM(input_dim, hidden, batch_first=True, num_layers=1)
        self.head = nn.Sequential(nn.Linear(hidden, 16), nn.ReLU(), nn.Linear(16, num_classes))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        output, _ = self.lstm(x)
        return self.head(output[:, -1, :])


class ErrorSignatureNet(nn.Module):
    def __init__(self, input_dim: int, num_classes: int) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.ReLU(),
            nn.Dropout(0.15),
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Linear(16, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def export_onnx(model: nn.Module, path: Path, input_shape: tuple[int, ...]) -> Path:
    """Export with a dynamic batch dimension and re-validate with onnxruntime."""
    model.eval()
    path.parent.mkdir(parents=True, exist_ok=True)
    example = torch.randn(*input_shape)
    torch.onnx.export(
        model,
        example,
        str(path),
        input_names=["input"],
        output_names=["output"],
        dynamic_axes={"input": {0: "batch"}, "output": {0: "batch"}},
        opset_version=17,
        do_constant_folding=True,
    )
    import onnxruntime as ort

    session = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
    _ = session.run(None, {"input": example.numpy()})
    return path


def quantize_dynamic(onnx_path: Path) -> Path | None:
    """INT8 dynamic quantisation of linear layers (keeps CPU inference fast/small)."""
    try:
        from onnxruntime.quantization import QuantType, quantize_dynamic

        target = onnx_path.with_name(onnx_path.stem + ".int8.onnx")
        quantize_dynamic(str(onnx_path), str(target), weight_type=QuantType.QInt8)
        return target
    except Exception:  # noqa: BLE001
        return None


class OnnxRunner:
    """Minimal ONNX Runtime CPU session wrapper with lazy load."""

    def __init__(self, path: str | Path) -> None:
        self.path = str(path)
        self._session = None
        self._input = None

    @property
    def available(self) -> bool:
        return self._session is not None or Path(self.path).exists()

    def load(self) -> bool:
        if self._session is not None:
            return True
        try:
            import onnxruntime as ort

            self._session = ort.InferenceSession(self.path, providers=["CPUExecutionProvider"])
            self._input = self._session.get_inputs()[0].name
            return True
        except Exception:  # noqa: BLE001
            return False

    def run(self, array: np.ndarray) -> np.ndarray:
        if not self.load():
            raise RuntimeError("onnx session unavailable")
        assert self._session is not None
        return self._session.run(None, {self._input: array.astype(np.float32)})[0]
