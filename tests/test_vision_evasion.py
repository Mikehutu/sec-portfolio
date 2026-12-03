"""Offline tests for sec_portfolio.vision (slice s06-vision-evasion)."""

from __future__ import annotations

import json

import numpy as np
import pytest

from sec_portfolio.vision import (
    SoftmaxClassifier,
    accuracy_curve,
    adversarial_train,
    fgsm,
    make_synthetic_dataset,
    pgd,
)
from sec_portfolio.vision.__main__ import EXIT_OK, EXIT_USAGE, main


@pytest.fixture(scope="module")
def dataset() -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    return make_synthetic_dataset(n_train=600, n_test=300, n_features=64, seed=42)


@pytest.fixture(scope="module")
def trained_model(
    dataset: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray],
) -> SoftmaxClassifier:
    X_train, y_train, _, _ = dataset
    model = SoftmaxClassifier(n_features=64, n_classes=2, seed=0)
    model.fit(X_train, y_train, epochs=180, lr=0.5)
    return model


def test_analytic_gradient_matches_numerical_approximation() -> None:
    rng = np.random.default_rng(7)
    X = rng.uniform(0.1, 0.9, size=(6, 12))
    y = rng.integers(0, 3, size=6)
    model = SoftmaxClassifier(n_features=12, n_classes=3, seed=3)
    model.W = rng.normal(0.0, 0.5, size=(12, 3))
    model.b = rng.normal(0.0, 0.2, size=3)

    analytic = model.grad_loss(X, y)
    numerical = np.zeros_like(X)
    h = 1e-6
    for i in range(X.shape[0]):
        for j in range(X.shape[1]):
            x_plus = X.copy()
            x_minus = X.copy()
            x_plus[i, j] += h
            x_minus[i, j] -= h
            numerical[i, j] = (model.loss(x_plus, y) - model.loss(x_minus, y)) / (2.0 * h)

    assert np.allclose(analytic, numerical, atol=1e-6, rtol=1e-5)


def test_clean_accuracy_exceeds_ninety_percent(
    dataset: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray],
    trained_model: SoftmaxClassifier,
) -> None:
    _, _, X_test, y_test = dataset
    clean = trained_model.accuracy(X_test, y_test)
    assert clean >= 0.90


def test_fgsm_drop_at_eps_015_is_at_least_030(
    dataset: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray],
    trained_model: SoftmaxClassifier,
) -> None:
    _, _, X_test, y_test = dataset
    clean = trained_model.accuracy(X_test, y_test)
    x_adv = fgsm(trained_model, X_test, y_test, eps=0.15)
    # Perturbation stays within the L_inf budget and [0, 1] input range.
    assert float(np.max(np.abs(x_adv - X_test))) <= 0.15 + 1e-12
    assert float(np.min(x_adv)) >= 0.0
    assert float(np.max(x_adv)) <= 1.0

    adv_acc = trained_model.accuracy(x_adv, y_test)
    assert clean - adv_acc >= 0.30


def test_sweep_returns_ascending_epsilons_with_monotone_drop(
    dataset: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray],
    trained_model: SoftmaxClassifier,
) -> None:
    _, _, X_test, y_test = dataset
    requested = [0.20, 0.0, 0.15, 0.05, 0.10]
    curve = accuracy_curve(trained_model, X_test, y_test, requested)
    assert list(curve.keys()) == sorted(requested)
    assert len(curve) == len(requested)
    assert curve[0.0] >= curve[0.15] >= curve[0.20]


def test_adversarial_training_recovers_over_half_fgsm_drop_and_reports_pgd(
    dataset: tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray],
    trained_model: SoftmaxClassifier,
) -> None:
    X_train, y_train, X_test, y_test = dataset
    eps = 0.15
    std_clean = trained_model.accuracy(X_test, y_test)
    std_fgsm = trained_model.accuracy(fgsm(trained_model, X_test, y_test, eps), y_test)
    drop = std_clean - std_fgsm
    assert drop >= 0.30

    hardened = adversarial_train(X_train, y_train, eps=eps, pgd_steps=5, epochs=180, lr=0.4, seed=0)
    adv_clean = hardened.accuracy(X_test, y_test)
    adv_fgsm = hardened.accuracy(fgsm(hardened, X_test, y_test, eps), y_test)
    adv_pgd = hardened.accuracy(
        pgd(hardened, X_test, y_test, eps=eps, steps=10, step_size=0.03), y_test
    )

    assert adv_clean >= 0.85
    # Must recover at least half of the standard model's FGSM drop.
    assert adv_fgsm >= std_fgsm + 0.5 * drop
    # PGD accuracy is evaluated independently and stays strong too.
    assert adv_pgd >= std_fgsm + 0.5 * drop


def test_cli_reports_clean_fgsm_and_pgd_separately(capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["--eps", "0.15", "--epochs", "120", "--pgd-steps", "5"])
    assert rc == EXIT_OK
    payload = json.loads(capsys.readouterr().out)
    assert payload["standard"]["clean_accuracy"] >= 0.90
    assert payload["standard"]["fgsm_drop"] >= 0.30
    assert "pgd_accuracy" in payload["adversarially_trained"]
    assert main(["--eps", "-0.1"]) == EXIT_USAGE
