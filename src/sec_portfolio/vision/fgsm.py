"""FGSM, PGD, epsilon sweeps, and Madry-style adversarial training in pure NumPy."""

from __future__ import annotations

from collections.abc import Sequence

import numpy as np

from .model import SoftmaxClassifier


def fgsm(
    model: SoftmaxClassifier,
    X: np.ndarray,
    y: np.ndarray,
    eps: float,
    *,
    clip_min: float = 0.0,
    clip_max: float = 1.0,
) -> np.ndarray:
    """Fast Gradient Sign Method (Goodfellow et al.): ``clip(X + eps * sign(grad_x L))``."""
    if eps < 0:
        raise ValueError("eps must be non-negative")
    arr_x = np.asarray(X, dtype=np.float64)
    if eps == 0:
        return np.clip(arr_x.copy(), clip_min, clip_max)
    grad = model.grad_loss(arr_x, y)
    perturbed = arr_x + eps * np.sign(grad)
    return np.clip(perturbed, clip_min, clip_max)


def pgd(
    model: SoftmaxClassifier,
    X: np.ndarray,
    y: np.ndarray,
    eps: float,
    steps: int = 10,
    step_size: float | None = None,
    *,
    clip_min: float = 0.0,
    clip_max: float = 1.0,
) -> np.ndarray:
    """Projected Gradient Descent under an ``L_inf`` ball of radius ``eps``."""
    if eps < 0:
        raise ValueError("eps must be non-negative")
    if steps < 1:
        raise ValueError("steps must be at least 1")
    arr_x = np.asarray(X, dtype=np.float64)
    if eps == 0:
        return np.clip(arr_x.copy(), clip_min, clip_max)
    alpha = (eps / max(steps, 1)) * 1.5 if step_size is None else float(step_size)
    if alpha <= 0:
        raise ValueError("step_size must be positive")

    lower = np.maximum(arr_x - eps, clip_min)
    upper = np.minimum(arr_x + eps, clip_max)
    x_adv = np.clip(arr_x.copy(), clip_min, clip_max)
    for _ in range(steps):
        grad = model.grad_loss(x_adv, y)
        x_adv = x_adv + alpha * np.sign(grad)
        x_adv = np.clip(x_adv, lower, upper)
    return x_adv


def accuracy_curve(
    model: SoftmaxClassifier,
    X: np.ndarray,
    y: np.ndarray,
    epsilons: Sequence[float],
    *,
    clip_min: float = 0.0,
    clip_max: float = 1.0,
) -> dict[float, float]:
    """Evaluate FGSM accuracy across ``epsilons``, returning keys in ascending order."""
    ordered = sorted(float(eps) for eps in epsilons)
    curve: dict[float, float] = {}
    for eps in ordered:
        x_adv = fgsm(model, X, y, eps, clip_min=clip_min, clip_max=clip_max)
        curve[eps] = model.accuracy(x_adv, y)
    return curve


def adversarial_train(
    X: np.ndarray,
    y: np.ndarray,
    eps: float,
    pgd_steps: int = 5,
    epochs: int = 150,
    *,
    lr: float = 0.4,
    l2: float = 1e-4,
    n_classes: int | None = None,
    clip_min: float = 0.0,
    clip_max: float = 1.0,
    seed: int = 0,
) -> SoftmaxClassifier:
    """Train a :class:`SoftmaxClassifier` with inner PGD maximisation (Madry et al.)."""
    arr_x = np.asarray(X, dtype=np.float64)
    arr_y = np.asarray(y, dtype=np.int64)
    if arr_x.ndim != 2:
        raise ValueError(f"expected 2D array X, got shape {arr_x.shape}")
    if epochs < 1:
        raise ValueError("epochs must be at least 1")
    inferred_classes = int(np.max(arr_y)) + 1 if n_classes is None else n_classes
    model = SoftmaxClassifier(arr_x.shape[1], inferred_classes, seed=seed)
    step_size = (eps / max(pgd_steps, 1)) * 1.5 if eps > 0 else 0.01
    for _ in range(epochs):
        x_adv = pgd(
            model,
            arr_x,
            arr_y,
            eps=eps,
            steps=pgd_steps,
            step_size=step_size,
            clip_min=clip_min,
            clip_max=clip_max,
        )
        model.step(x_adv, arr_y, lr=lr, l2=l2)
    return model
