"""Pure-NumPy softmax classifier with analytic gradients and synthetic Gaussian dataset."""

from __future__ import annotations

import numpy as np


def make_synthetic_dataset(
    n_train: int = 600,
    n_test: int = 300,
    n_features: int = 64,
    *,
    seed: int = 42,
    clip_min: float = 0.0,
    clip_max: float = 1.0,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Generate two 64-D Gaussian blobs with both robust and non-robust features.

    The first ``n_robust = max(4, n_features // 8)`` coordinates carry a large mean
    separation (surviving ``L_inf`` perturbations at ``eps=0.15``), while the remaining
    coordinates carry a smaller separation with lower variance that standard ERM exploits
    heavily and FGSM easily flips. Inputs are clipped to ``[clip_min, clip_max]``.
    """
    if n_features < 8:
        raise ValueError("n_features must be at least 8")
    rng = np.random.default_rng(seed)
    n_robust = max(4, n_features // 8)

    shift = np.full(n_features, 0.065, dtype=np.float64)
    shift[:n_robust] = 0.28

    scale = np.full(n_features, 0.09, dtype=np.float64)
    scale[:n_robust] = 0.16

    center = 0.5 * (clip_min + clip_max)

    def _sample(count: int) -> tuple[np.ndarray, np.ndarray]:
        y = rng.integers(0, 2, size=count, dtype=np.int64)
        signs = np.where(y == 1, 1.0, -1.0)[:, None]
        noise = rng.normal(loc=0.0, scale=scale, size=(count, n_features))
        X = np.clip(center + signs * shift[None, :] + noise, clip_min, clip_max)
        return X.astype(np.float64), y

    X_train, y_train = _sample(n_train)
    X_test, y_test = _sample(n_test)
    return X_train, y_train, X_test, y_test


class SoftmaxClassifier:
    """Linear softmax classifier in pure NumPy with exact analytic input gradients."""

    def __init__(self, n_features: int, n_classes: int, *, seed: int = 0) -> None:
        if n_features < 1 or n_classes < 2:
            raise ValueError("n_features must be >= 1 and n_classes must be >= 2")
        self.n_features = n_features
        self.n_classes = n_classes
        rng = np.random.default_rng(seed)
        self.W: np.ndarray = rng.normal(0.0, 0.01, size=(n_features, n_classes)).astype(np.float64)
        self.b: np.ndarray = np.zeros(n_classes, dtype=np.float64)

    def _validate_X(self, X: np.ndarray) -> np.ndarray:
        arr = np.asarray(X, dtype=np.float64)
        if arr.ndim != 2 or arr.shape[1] != self.n_features:
            raise ValueError(f"expected X of shape (N, {self.n_features}), got {arr.shape}")
        return arr

    def _validate_y(self, y: np.ndarray, n_samples: int) -> np.ndarray:
        arr = np.asarray(y, dtype=np.int64)
        if arr.ndim != 1 or arr.shape[0] != n_samples:
            raise ValueError(f"expected y of shape ({n_samples},), got {arr.shape}")
        if np.any((arr < 0) | (arr >= self.n_classes)):
            raise ValueError(f"class labels must lie in [0, {self.n_classes - 1}]")
        return arr

    def logits(self, X: np.ndarray) -> np.ndarray:
        arr = self._validate_X(X)
        return arr @ self.W + self.b

    def probs(self, X: np.ndarray) -> np.ndarray:
        z = self.logits(X)
        shifted = z - np.max(z, axis=1, keepdims=True)
        exp_z = np.exp(shifted)
        return exp_z / np.sum(exp_z, axis=1, keepdims=True)

    def predict(self, X: np.ndarray) -> np.ndarray:
        return np.argmax(self.logits(X), axis=1).astype(np.int64)

    def accuracy(self, X: np.ndarray, y: np.ndarray) -> float:
        arr_x = self._validate_X(X)
        arr_y = self._validate_y(y, arr_x.shape[0])
        if arr_x.shape[0] == 0:
            raise ValueError("cannot compute accuracy on empty dataset")
        return float(np.mean(self.predict(arr_x) == arr_y))

    def loss(self, X: np.ndarray, y: np.ndarray) -> float:
        """Mean cross-entropy loss over the batch."""
        arr_x = self._validate_X(X)
        arr_y = self._validate_y(y, arr_x.shape[0])
        p = np.clip(self.probs(arr_x), 1e-12, 1.0)
        return float(-np.mean(np.log(p[np.arange(arr_x.shape[0]), arr_y])))

    def grad_loss(self, X: np.ndarray, y: np.ndarray) -> np.ndarray:
        """Exact analytic gradient of mean cross-entropy loss with respect to ``X``."""
        arr_x = self._validate_X(X)
        arr_y = self._validate_y(y, arr_x.shape[0])
        n = arr_x.shape[0]
        p = self.probs(arr_x)
        one_hot = np.zeros_like(p)
        one_hot[np.arange(n), arr_y] = 1.0
        dlogits = (p - one_hot) / float(n)
        return dlogits @ self.W.T

    def step(self, X: np.ndarray, y: np.ndarray, lr: float, l2: float = 1e-4) -> float:
        """Apply one gradient-descent update to ``W`` and ``b`` and return pre-step loss."""
        arr_x = self._validate_X(X)
        arr_y = self._validate_y(y, arr_x.shape[0])
        n = arr_x.shape[0]
        p = self.probs(arr_x)
        loss_val = float(-np.mean(np.log(np.clip(p[np.arange(n), arr_y], 1e-12, 1.0))))
        one_hot = np.zeros_like(p)
        one_hot[np.arange(n), arr_y] = 1.0
        dlogits = (p - one_hot) / float(n)
        grad_w = arr_x.T @ dlogits + l2 * self.W
        grad_b = np.sum(dlogits, axis=0)
        self.W -= lr * grad_w
        self.b -= lr * grad_b
        return loss_val

    def fit(
        self,
        X: np.ndarray,
        y: np.ndarray,
        epochs: int = 150,
        lr: float = 0.5,
        *,
        l2: float = 1e-4,
    ) -> SoftmaxClassifier:
        if epochs < 1:
            raise ValueError("epochs must be at least 1")
        if lr <= 0:
            raise ValueError("lr must be positive")
        for _ in range(epochs):
            self.step(X, y, lr=lr, l2=l2)
        return self
