# NOI-1/2 — Native EMK observer-intervention recognition

Author: Monty · research candidate, 1 January 2027.

## Prior public lineage (not a new patent or priority assertion)

- [SETU v2 EMK-1, 14 December 2026](https://github.com/Monty-Dabas/Publications/blob/2eadebb1a35435f362e7f1a56b9fbe5a40b234b4/setu/mobile/EMK.md) already uses independently reconstructed expected and received path commitments. An unchanged ciphertext with an altered outer counter is withheld; a lawful retry preserves recovery. Exact stage comparison, not the scalar curvature score alone, gates acceptance. Its pairing/document authentication uses standard post-quantum components.
- [EMK-C1 C2, C3, C6](https://github.com/Monty-Dabas/Publications/blob/2eadebb1a35435f362e7f1a56b9fbe5a40b234b4/papers/emk-ugd-algebra/CONNECTION_CALCULUS.md) proves frame-corrected curvature, gauge covariance and the observer faithfulness gate. [T24](https://github.com/Monty-Dabas/Recognition-Kernel-Framework/blob/e8e3089745bf7dc0532d01c62a5f660f5658c6f0/theorum/24_clock_free_recognition_seam_cut_calculus.md) supplies ordered transition composition and retained memory.
- [CRD-1–8](https://github.com/Monty-Dabas/Publications/blob/c9376d30b746a7bf41708a9fd61fd8297b2776f2/papers/emk-recognition-geometry/CIRCULAR_RECOGNITION_DYNAMICS.md) distinguishes point, operator and memory return. SMP-1 v2 is a separate exact lifted-tick reconstruction contract; SMP-2 is a conditional ML-DSA-65 signature reduction.

No confidential filing record is reproduced or used to claim a mathematical
result. This note resumes the public curvature-safe path-verification line.

## NOI-1 — relative prefix seam memory detects any represented operator change

Fix a declared finite event schedule and the group of invertible packets
in the associative EMK sector

    X = a I + b K + c R + d RK,    K²=I, R²=-I, KR=-RK.

Coefficients are rational cut scalars in the executable example; the theorem
uses only group associativity and inverse. Let A_i be the independently trusted
expected ordered transport and B_i the faithfully captured actual one. Define
prefixes (rightmost acts first)

    P_0 = Q_0 = I,
    P_i = A_i P_(i-1),    Q_i = B_i Q_(i-1),
    S_i = P_i^{-1} Q_i.

S_i is the relative seam-memory operator, not EMK-C1's connection curvature
tensor itself. The endpoint S_n alone can be blind to a repaired loop.

**Theorem (exact equality):**

    (S_i = I for every declared i)  iff  (A_i = B_i for every declared i).

Proof: forward equality of prefixes follows by multiplying S_i=I by P_i.
Then B_i=Q_i Q_(i-1)^(-1)=P_i P_(i-1)^(-1)=A_i. Conversely, identical
step operators give identical prefixes by induction and S_i=I. QED.

At the first changed admitted event j, P_(j-1)=Q_(j-1), invertible;
B_j != A_j makes Q_j != P_j, hence S_j != I. A later cancellation cannot
erase that earlier distinction if it is retained. For example A=(I,I) and
B=(R,R^(-1)) have the same endpoint but nontrivial first residue R.
Therefore the full observer check must not be replaced by endpoint curvature
or final holonomy alone. If schedule lengths differ, withhold instead of
silently comparing a shorter prefix. If actual operators are not faithfully
observed, or if the source expected path is itself untrusted, the theorem
does not detect unrepresented alterations.

## NOI-2 — common observer/reference transport preserves the verdict

Let g_i be invertible changes of frame at each declared vertex, applied
coherently to both expected and actual transport:

    A'_i = g_i^(-1) A_i g_(i-1),
    B'_i = g_i^(-1) B_i g_(i-1).

Adjacent factors cancel, giving P'_i=g_i^(-1) P_i g_0 and
Q'_i=g_i^(-1) Q_i g_0. Therefore

    S'_i = (P'_i)^(-1) Q'_i = g_0^(-1) S_i g_0.

Since conjugation is invertible, S'_i=I iff S_i=I. QED.
A coordinate/frame change acting coherently is not itself an unauthorized
physical intervention. An actual change to the represented transport cannot
be hidden by a common invertible reference change. There is no assertion
that *every* passive observer changes physical curvature; pure frame changes
and curvature-blind/unchanged interventions are distinct cases.

## Quantum relevance and the remaining distinction

NOI-1/2 are exact algebraic implications; their validity on *trusted supplied
inputs* does not depend on whether the party choosing a changed path is
classical or quantum. Even an adversary with unbounded computation cannot
produce a different admitted operator sequence and make all exact relative
prefix residues identity **for the same faithfully captured inputs and
independently fixed reference**. This is detection completeness, not
unconditional cryptographic security. An adversary could target the trusted
measurement, registration, signer, event schedule or reference distribution.
Public deterministic geometry alone does not supply a secret, entropy or
unforgeability. The existing SMP-2 standard ML-DSA reduction remains separate.
No confidentiality, passive-eavesdropping detector, quantum measurement law,
physical backaction theorem, unrestricted continuous-path identity or
production actuation authority is asserted.

## Replay

```sh
python3.12 -B -m unittest discover -s tests -p test_native_observer_guard.py
python3.12 -OB -m unittest discover -s tests -p test_native_observer_guard.py
```

Both locally passed 4/4 tests, including 256 unchanged four-step histories,
3,072 single-step substitutions, native generator/inverse identities,
endpoint-cancelled loop, common frame covariance and malformed/singular
input refusals. These are finite synthetic checks of the exact proof, not
independent external audit or CI status.
