# Slice Plan: s06-vision-evasion

## Goal

Ship the `vision` package: a NumPy softmax classifier with analytic gradients, an FGSM
perturbation generator, an epsilon sweep, PGD adversarial training, and an evaluation that
reports clean and robust accuracy honestly.

## Target files

- src/sec_portfolio/vision/__init__.py
- src/sec_portfolio/vision/README.md
- src/sec_portfolio/vision/__main__.py
- src/sec_portfolio/vision/model.py
- src/sec_portfolio/vision/fgsm.py
- tests/test_vision_evasion.py

## Research basis

See docs/research/s06-vision-evasion.md. FGSM follows Goodfellow et al.; adversarial training
follows Madry et al.'s robust-optimisation framing with PGD; evaluation follows the
obfuscated-gradients and adversarial-robustness checklists.

## Contract

- `SoftmaxClassifier(n_features, n_classes)` with `fit(X, y, epochs, lr)`, `logits(X)`,
  `probs(X)`, `predict(X)`, `accuracy(X, y)`, and `grad_loss(X, y) -> ndarray` (analytic).
- `fgsm(model, X, y, eps) -> ndarray` computes `X + eps * sign(grad_loss)` and clips to the
  input range.
- `accuracy_curve(model, X, y, epsilons) -> dict[float, float]`.
- `pgd(model, X, y, eps, steps, step_size) -> ndarray` for evaluation and adversarial training.
- `adversarial_train(X, y, eps, pgd_steps, epochs) -> SoftmaxClassifier`.
- The dataset is synthetic: two Gaussian blobs in 64 dimensions with a known Bayes boundary.

## Success Criteria

- AC1: clean accuracy on the synthetic test set is at least 0.90.
  Check: `pytest -q tests/test_vision_evasion.py -k clean_accuracy`
- AC2: at `eps=0.15`, FGSM lowers accuracy by at least 0.30 versus clean.
  Check: `pytest -q tests/test_vision_evasion.py -k fgsm_drop`
- AC3: the epsilon sweep returns one accuracy per requested epsilon, in ascending order.
  Check: `pytest -q tests/test_vision_evasion.py -k sweep`
- AC4: the adversarially trained model recovers at least half of the FGSM drop, and its PGD
  accuracy is reported separately.
  Check: `pytest -q tests/test_vision_evasion.py -k adversarial_training`
- AC5: the full module suite passes.
  Check: `pytest -q tests/test_vision_evasion.py`

## Constraints

- NumPy only; no torch, no pretrained weights, no downloads, no GPU.
- Gradients are analytic and unit-tested against a numerical approximation.
- The README states that toy-model robustness says nothing about a production vision system.

## Out of scope

- Real image datasets, CNNs, physical-world patches, defence claims beyond the measured attacks.
