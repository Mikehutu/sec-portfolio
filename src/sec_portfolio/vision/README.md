# vision — FGSM / PGD evasion and adversarial training in pure NumPy

> **In Plain English (ELI5):** Machine-learning classifiers can be fooled by tiny, carefully aimed mathematical nudges called adversarial perturbations. `vision` trains a small pure-NumPy classifier, shows how a one-step nudge (FGSM) makes its accuracy plunge, and then retrains it with adversarial examples (PGD) so it learns to ignore fragile shortcuts.

A pure-NumPy softmax classifier with exact analytic gradients, FGSM and PGD L-infinity
perturbation generators, an epsilon sweep, and Madry-style adversarial training over a
synthetic 64-dimensional Gaussian dataset. No PyTorch, no pretrained weights, no GPU, no
network.

## Run

```bash
PYTHONPATH=src .venv/bin/python -m sec_portfolio.vision --eps 0.15
```

Outputs a JSON report naming the threat model, clean accuracy, FGSM accuracy, PGD accuracy,
accuracy drop, and epsilon sweep for both a standard model and an adversarially trained model.

## Contract

- `SoftmaxClassifier(n_features, n_classes)` — `fit(X, y, epochs, lr)`, `logits(X)`,
  `probs(X)`, `predict(X)`, `accuracy(X, y)`, `loss(X, y)`, and exact analytic
  `grad_loss(X, y) -> ndarray`.
- `fgsm(model, X, y, eps) -> ndarray` — one-step `L_inf` attack clipped to `[0.0, 1.0]`.
- `accuracy_curve(model, X, y, epsilons) -> dict[float, float]` — FGSM accuracy at each
  requested epsilon in ascending order.
- `pgd(model, X, y, eps, steps, step_size) -> ndarray` — multi-step projected gradient descent
  within the `L_inf` ball and input bounds.
- `adversarial_train(X, y, eps, pgd_steps, epochs) -> SoftmaxClassifier` — trains on inner PGD
  adversarial examples and evaluates against both FGSM and PGD separately.

## What this proves

- Analytic input gradients match central finite-difference numerical approximations to `< 1e-6`.
- Standard ERM reaches `>= 0.90` clean accuracy on the synthetic 64-D dataset, and FGSM at
  `eps=0.15` drops accuracy by at least `0.30` by flipping non-robust features.
- PGD adversarial training recovers more than half of the FGSM accuracy drop while reporting
  PGD accuracy separately (no gradient masking on a linear softmax model).

## What this does not prove

- **Production vision robustness.** Robustness on a toy 64-dimensional linear classifier says
  nothing about a CNN, ViT, or real camera pipeline.
- **General robustness beyond the tested threat model.** Numbers apply only to the synthetic
  distribution, `L_inf` norm, and `eps` reported in the output.
- **Physical-world attacks or gradient-masking defences.** Physical patches are out of scope,
  and gradient masking is not a defence.

## Tests

```bash
.venv/bin/pytest -q tests/test_vision_evasion.py
```
