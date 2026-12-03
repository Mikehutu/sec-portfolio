"""Pure-NumPy softmax classifier, FGSM/PGD attacks, and adversarial training."""

from .fgsm import accuracy_curve, adversarial_train, fgsm, pgd
from .model import SoftmaxClassifier, make_synthetic_dataset

__all__ = [
    "SoftmaxClassifier",
    "accuracy_curve",
    "adversarial_train",
    "fgsm",
    "make_synthetic_dataset",
    "pgd",
]
