# Research — s06-vision-evasion

## Question

What does FGSM actually demonstrate, how do we measure the drop without fooling ourselves,
and what does adversarial training buy on a toy model?

## Prior art

| Source | What it does | What we take | What we reject |
|---|---|---|---|
| Goodfellow et al., FGSM [1] | Explains adversarial examples via linearity and gives a one-step gradient attack | The perturbation rule and the linearity argument | Their MNIST-scale training setup |
| Madry et al. [2] | Frames robustness as robust optimisation; uses PGD for training and evaluation | Adversarial training with an inner maximisation, and PGD as the evaluation attack | Full CIFAR-10 ResNet training |
| Athalye et al., obfuscated gradients [3] | Shows defences that mask gradients give a false sense of security | The rule that a defence must be evaluated with a stronger attack than the one it trained on | Their specific defence breaks |
| Carlini et al., "On Evaluating Adversarial Robustness" [4] | Checklist of evaluation pitfalls | Reporting threat model, epsilon, and attack strength alongside accuracy | Their full benchmark suite |
| Adversarial Patch [5] | A localised, universal patch attack | The concept of a patch as an alternative perturbation shape | Physical-world rendering |

## Technique notes

FGSM perturbs along the sign of the input gradient [1]:

```
x' = x + eps * sign(grad_x J(theta, x, y))
```

For an L-infinity budget `eps`, every pixel moves by at most `eps`. On a linear model the
change in logit is proportional to `eps * sum(|w|)`, which is why even small `eps` flips
labels. We use a NumPy softmax classifier with an analytic gradient, so there is no framework
dependency and the gradient is exact rather than autodiff-approximated.

Measurement discipline [3][4]:

- Report clean accuracy and adversarial accuracy at several `eps` values, not one number.
- The primary acceptance criterion is a drop of at least 0.30 at the chosen `eps`; a smaller
  drop means the attack is not working, not that the model is robust.
- Adversarial training uses PGD with a few steps for the inner maximisation [2], and the
  hardened model is then evaluated with FGSM **and** PGD. Reporting only FGSM after training
  on FGSM would overstate robustness.
- Gradient masking is called out explicitly: a defence that makes gradients unusable is not
  robustness, and on a linear toy model there is nowhere to hide.

The toy classifier is deliberately simple (a softmax over flattened 8x8 inputs). The point is
the mechanics and the measurement, not image-scale performance.

## Feasibility on our hardware

NumPy only, CPU, milliseconds per run. No pretrained weights, no downloads, no GPU. The
dataset is synthetic: two Gaussian blobs in 64 dimensions with a known Bayes boundary, so
clean accuracy is computable and the perturbation effect is interpretable.

## Design decisions forced by the research

1. Analytic gradients in NumPy, no deep-learning framework, so the attack maths is auditable.
2. Accuracy is reported across an epsilon sweep; the test asserts the drop at a named epsilon.
3. Adversarial training uses PGD, and evaluation uses both FGSM and PGD.
4. The README states that robustness on a toy linear model says nothing about a real vision
   system, and that gradient masking is not a defence.
5. No pretrained model, no external dataset, no network.

## Claims we can make

- FGSM lowers accuracy on the toy classifier by at least 0.30 at the tested epsilon.
- Adversarial training recovers part of the drop, measured against both FGSM and PGD.
- The evaluation reports the threat model and epsilon, not just a percentage.

## Claims we cannot make

- Any claim about evading a production vision model or a real camera pipeline.
- That the adversarially trained toy model is robust in general; robustness is measured
  against the attacks we ran, at the epsilon we chose.
- Anything about physical-world adversarial patches; the patch paper is cited as context only.

## Sources

1. Goodfellow, Shlens, Szegedy, "Explaining and Harnessing Adversarial Examples" —
   https://arxiv.org/abs/1412.6572
2. Madry et al., "Towards Deep Learning Models Resistant to Adversarial Attacks" —
   https://arxiv.org/abs/1706.06083
3. Athalye, Carlini, Wagner, "Obfuscated Gradients Give a False Sense of Security" —
   http://proceedings.mlr.press/v80/athalye18a/athalye18a.pdf
4. Carlini et al., "On Evaluating Adversarial Robustness" —
   https://arxiv.org/abs/1902.06705
5. Brown et al., "Adversarial Patch" — https://arxiv.org/abs/1712.09665

Fetched: 2; search-result only: 3
