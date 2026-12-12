# **A Foundational Monograph on the Semantic Preservation Calculus**
## **2.4 Semantic Invariants and Representability**

The previous sections established that the semantic quotient `X/{\\sim_I}` is the canonical representation of a system’s semantics, proven by its initiality in the category `SemFact(I)`. We now demonstrate the profound consequence of this fact: the semantic quotient is the universal object for *reasoning about* the system’s properties. It is the mathematical object that represents the very concept of semantic invariance.

**Definition 2.4.1 (Semantic Invariant).** Let `(X, M, I)` be an SPC structure and `A` be a set of observable properties. A function `v: X → A` is a **semantic invariant** with respect to `I` if its value is constant on semantic equivalence classes. That is, for all `x, y ∈ X`:

`x \\sim_I y \\implies v(x) = v(y)`.

A semantic invariant is a property of a state whose value depends only on the state’s *meaning*, not its particular syntactic representation.

**Theorem 2.4.2 (Characterization of Semantic Invariants).** A function `v: X → A` is a semantic invariant if and only if it factors uniquely through the canonical projection `q_I: X → X/{\\sim_I}`.

*Proof.* This theorem is a direct application of the Universal Factorization Property established in §2.1. The condition for `v` to be a semantic invariant—`x \\sim_I y ⇒ v(x) = v(y)`—is precisely the condition that `v` is compatible with `\\sim_I`. By Theorem 2.1 (specialized to `q_I`), this is the necessary and sufficient condition for the existence of a unique map `v̄: X/{\\sim_I} → A` such that `v = v̄ ∘ q_I`. □

```mermaid
graph TD
    subgraph Semantic Invariant Factorization
        X -- q_I --> X/{\\sim_I};
        X -- v (Semantic Invariant) --> A;
        X/{\\sim_I} -.->|∃! v̄| A;
    end
```

**Interpretation 2.4.3.** This theorem provides the essential link between the abstract property of invariance and the concrete construction of the quotient. It proves that the semantic quotient `X/{\\sim_I}` is the universal domain for all possible semantic invariants. Any question that can be asked about the system’s semantics can be reformulated as a function on this simpler, canonical space.

This correspondence can be expressed precisely using the language of hom-sets.

**Corollary 2.4.4 (The Set of Semantic Invariants).** For any set `A`, there is a canonical bijection:

`Φ: \\operatorname{Hom}_{\\mathbf{Set}}(X/{\\sim_I}, A) \\cong \{ v ∈ \\operatorname{Hom}_{\\mathbf{Set}}(X, A) \\mid v \\text{ is a semantic invariant} \\}`

*Proof.* The bijection `Φ` maps a function `h: X/{\\sim_I} → A` to the composite `h ∘ q_I`. This composite is a semantic invariant by construction. The inverse `Φ⁻¹` maps a semantic invariant `v` to the unique `v̄` guaranteed to exist by Theorem 2.4.2. □

This result is deeper than it appears. It tells us that the semantic quotient does not just *enable* the study of invariants; it *represents* the very structure of invariance itself. This is formalized by casting it as the representing object for a functor.

**Interpretation 2.4.5 (The Functor of Semantic Invariants).** Let `\\mathcal{S}_I: \\mathbf{Set} → \\mathbf{Set}` be the **functor of semantic invariants**, which maps any set `A` to the set of all semantic invariants from `X` to `A`. Corollary 2.4.4 is the component at `A` of a natural isomorphism:

`\\mathcal{S}_I(-) \\cong \\operatorname{Hom}_{\\mathbf{Set}}(X/{\\sim_I}, -)`

By the definition of a representable functor, this natural isomorphism means that the functor of semantic invariants `\\mathcal{S}_I` is **represented by the object `X/{\\sim_I}`**. This is the ultimate statement of canonicity. The semantic quotient is the universal object that embodies the structure of all possible semantic properties of the interpreted system `(X, I)`. The study of the system\'s properties is thus reduced to the study of the maps from this single, canonical object.
