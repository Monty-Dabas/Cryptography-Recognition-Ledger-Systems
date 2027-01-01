# EMK seam-memory path v2 — exact identity and conditional quantum-resistant authentication

Author: Monty · experimental candidate · 1 January 2027.

## 1. Why the legacy geometry alone was blind

The v1 curvature and determinant-line-return summaries are useful diagnostics
but not injective encodings of raw path histories. For example, two smooth
paths with different slopes and two different cancellation loops give equal
legacy summaries. This is not an HMAC forgery. The original HMAC code remains
unchanged and must not be mistaken for a new cryptographic primitive.

The v2 representation applies the retained-memory principle of
[CRD-1–8](https://github.com/Monty-Dabas/Publications/blob/c9376d30b746a7bf41708a9fd61fd8297b2776f2/papers/emk-recognition-geometry/CIRCULAR_RECOGNITION_DYNAMICS.md)
and the visible/memory cut in [T24](https://github.com/Monty-Dabas/Recognition-Kernel-Framework/blob/e8e3089745bf7dc0532d01c62a5f660f5658c6f0/theorum/24_clock_free_recognition_seam_cut_calculus.md).
Those results motivate preserving the distinctions omitted by the visible
projection, not asserting that their original operator normal forms identify
every raw word. The exact codec below is a new, separately scoped finite
representation inspired by that principle.

## 2. SMP-1 — exact lifted path identity (proved)

Fix even integer T > 0 ticks per turn, 1 <= n <= 64 signed integer phase samples
p_0,...,p_(n-1), and 0 <= m <= 64 ordered integer connection increments
c_0,...,c_(m-1). Each input lies in the declared signed 31-bit magnitude range.
The supplied ticks are the target, not an unmeasured continuous path.
Write p_0 = T w_0 + q_0 with 0 <= q_0 < T. Define

    d_1 = p_1 - p_0                  (when n >= 2)
    a_i = (p_i - p_(i-1)) - (p_(i-1) - p_(i-2)),  i >= 2.

The visible readout records length, final phase and sheet, wrapped absolute
turn sum and holonomy modulo T. Complementary seam memory is

    M = (q_0, w_0, d_1, (a_2,...,a_(n-1)), (c_0,...,c_(m-1))).

For n=1 use a canonical absent tangent. Unlike the old scalar memory score,
this retains signed, ordered, unwrapped transitions and connection history.
The sheet records the winding lost by phase modulo T. Do not wrap, sum or
discard the complementary increments.

**Proof:** recover p_0 = T w_0 + q_0. For n >= 2 recover p_1 = p_0+d_1.
For i >= 2 use d_i=d_(i-1)+a_i and p_i=p_(i-1)+d_i. Induction uniquely
recovers every p_i; ordered c_i are retained verbatim. Hence the encoding of
the declared path and its context (T, scope, record ID, payload anchor) is
injective; equality of exact canonical bytes implies equality of every input.
Distinct admitted paths cannot have equal full v2 records even if their
visible summaries agree. The verifier recomputes the summary and requires
strict canonical re-encoding. QED.

The cost is O(n+m) retained coordinates and processing, not a constant-size
collision-free commitment or compression claim. Different continuous paths
can still have identical supplied ticks; the theorem concerns the finite
declared representation, not arbitrary topology, gauge equivalence or physical
observation. An external payload digest is a supplied anchor, not proven
injective over arbitrary payloads.

## 3. SMP-2 — conditional quantum unforgeability transfer (proved reduction)

The prototype signs the **entire exact canonical record**, without reducing
the path to a geometric score or an extra hash, using standard ML-DSA-65 under
the fixed domain context RKF-EMK-SEAM-PATH-V2. The verifier uses the authentic
expected public key, fixed context, intended scope/record ID/payload anchor,
strict parser and matching signature. Standard reference: [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final).
This is an implementation adapter, not a new ML-DSA implementation or validation
certificate for the library.

Fix the conventional quantum-computational EUF-CMA experiment with classical
adaptive signing queries (not superposition access to the signing oracle).
Assume ML-DSA-65 satisfies unforgeability in that model for the fixed context.
A path adversary wins by producing a valid signed, admitted transcript whose
complete record was never signed for that key and context.

**Reduction:** B receives the signature challenger public key and classical
signing oracle. B runs A, encodes every admissible query by SMP-1 and forwards
that canonical message under the fixed context to the challenger. To answer
verification, B uses the public verifier. If A outputs a valid fresh path
record and signature, B outputs its exact canonical bytes and signature.
SMP-1 and canonical parsing imply a different complete path record has a different
signed message; freshness ensures the message was never queried. Acceptance
implies the underlying signature verifies. The simulated distribution is the
same, so

    Adv_QEUF-CMA_path(A) <= Adv_QEUF-CMA_ML-DSA-65(B)

with the same signing-query count and linear per-path encoding overhead.
For this ideal wrapper game the reduction loses no success probability.
This establishes a conditional preservation of the underlying quantum
unforgeability bound, not an independent lattice hardness proof, a new
quantum-hard primitive, or unconditional unbreakability. No extra security
bits are claimed from geometry. If the signature assumption fails, SMP-1
still holds as a representation theorem, not as authentication. Replay of
the identical previously signed record is outside EUF-CMA and requires
external state/policy; this adapter does not implement that. No confidentiality,
secret-key establishment, physical side-channel security or live transaction
authorization is supplied. Authentic public-key distribution is an explicit
precondition.

## 4. Reproduce

The optional experimental module requires a backend with ML-DSA-65 support
(e.g. cryptography 50.0.0 tested here). Use a trusted isolated environment;
no real wallet, production keys or services.

```sh
python3.12 -B -m unittest discover -s tests -p test_seam_path_v2.py
python3.12 -OB -m unittest discover -s tests -p test_seam_path_v2.py
```

4/4 tests passed in each mode locally, including exhaustive 10,140 path
roundtrips with no full-record aliases, old geometric counterexample,
winding/connection controls, and actual ML-DSA-65 signature verification,
mutation and wrong-key rejection. This is author-side finite synthetic replay,
not independent audit or quantum hardware experimentation.
