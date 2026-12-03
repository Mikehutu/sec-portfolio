"""``python -m sec_portfolio.vision``: run FGSM/PGD evaluation and adversarial training."""

from __future__ import annotations

import argparse
import json
import math
import sys
from collections.abc import Sequence

from .fgsm import accuracy_curve, adversarial_train, fgsm, pgd
from .model import SoftmaxClassifier, make_synthetic_dataset

EXIT_OK, EXIT_USAGE = 0, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m sec_portfolio.vision",
        description="FGSM and PGD robustness benchmark on a synthetic 64-D NumPy classifier.",
    )
    parser.add_argument("--eps", type=float, default=0.15, help="L-infinity attack budget")
    parser.add_argument("--epochs", type=int, default=180, help="training epochs")
    parser.add_argument("--pgd-steps", type=int, default=10, help="PGD evaluation steps")
    parser.add_argument("--seed", type=int, default=42, help="dataset RNG seed")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if not math.isfinite(args.eps) or args.eps < 0 or args.epochs < 1 or args.pgd_steps < 1:
        print("vision: invalid numeric arguments", file=sys.stderr)
        return EXIT_USAGE

    X_train, y_train, X_test, y_test = make_synthetic_dataset(seed=args.seed)
    standard = SoftmaxClassifier(n_features=X_train.shape[1], n_classes=2, seed=0)
    standard.fit(X_train, y_train, epochs=args.epochs, lr=0.5)

    hardened = adversarial_train(
        X_train, y_train, eps=args.eps, pgd_steps=5, epochs=args.epochs, lr=0.4, seed=0
    )

    epsilons = [0.0, 0.05, 0.10, args.eps, 0.25]
    std_clean = standard.accuracy(X_test, y_test)
    std_fgsm = standard.accuracy(fgsm(standard, X_test, y_test, args.eps), y_test)
    std_pgd = standard.accuracy(
        pgd(standard, X_test, y_test, args.eps, steps=args.pgd_steps), y_test
    )

    adv_clean = hardened.accuracy(X_test, y_test)
    adv_fgsm = hardened.accuracy(fgsm(hardened, X_test, y_test, args.eps), y_test)
    adv_pgd = hardened.accuracy(
        pgd(hardened, X_test, y_test, args.eps, steps=args.pgd_steps), y_test
    )

    report = {
        "threat_model": f"white-box L_inf (eps={args.eps}, input_range=[0.0, 1.0])",
        "dataset": "synthetic 64-D two-blob Gaussian (robust + non-robust features)",
        "standard": {
            "clean_accuracy": round(std_clean, 4),
            "fgsm_accuracy": round(std_fgsm, 4),
            "pgd_accuracy": round(std_pgd, 4),
            "fgsm_drop": round(std_clean - std_fgsm, 4),
            "epsilon_sweep": {
                str(k): round(v, 4)
                for k, v in accuracy_curve(standard, X_test, y_test, epsilons).items()
            },
        },
        "adversarially_trained": {
            "clean_accuracy": round(adv_clean, 4),
            "fgsm_accuracy": round(adv_fgsm, 4),
            "pgd_accuracy": round(adv_pgd, 4),
        },
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
