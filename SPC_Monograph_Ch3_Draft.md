# **A Foundational Monograph on the Semantic Preservation Calculus**
## **Chapter 3: The Category of Interpreted Systems**

### **Introduction**

In Chapter 2, we analyzed the internal structure of a single interpreted system `(X, I)`, demonstrating that its semantics are canonically represented by the quotient object `X/{\\sim_I}`. We now elevate our perspective to study the relationships *between* such systems. The goal of this chapter is to construct a category of all interpreted systems and to define a functor that maps each system to its canonical semantic quotient. This will allow us to reason about semantic preservation and reduction not just within a single system, but across a whole universe of them, ultimately revealing deep structural properties through the language of adjunctions.

### **3.1 The Category of Interpreted Systems**

We begin by formalizing the objects and morphisms of our domain of study.

**Definition 3.1.1 (Interpreted System).** An **interpreted system** is a pair `(X, I)` where `X` is a set (the state space) and `I: X → S` is a function (the interpretation) for some set `S` (the semantic domain).

**Definition 3.1.2 (Morphism of Interpreted Systems).** Let `(X, I_X: X → S)` and `(Y, I_Y: Y → T)` be two interpreted systems. A **morphism** `f: (X, I_X) → (Y, I_Y)` is a function `f: X → Y` such that the semantic assignment is preserved. That is, for all `x₁, x₂ ∈ X`:

`I_X(x₁) = I_X(x₂) \\implies I_Y(f(x₁)) = I_Y(f(x₂))`

This condition ensures that a morphism `f` cannot introduce semantic distinctions that were not already present in the source object. If two states in `X` are semantically identical, their images under `f` must also be semantically identical in `Y`. This can be expressed more concisely as `\\sim_{I_X} ⊆ \\sim_{I_Y ∘ f}`.

**Proposition 3.1.3 (Universal Property of Morphisms).** A map `f: X → Y` is a morphism of interpreted systems `(X, I_X) → (Y, I_Y)` if and only if the map `I_Y ∘ f` factors through the semantic quotient `q_{I_X}: X → X/{\\sim_{I_X}}`.

*Proof.* The condition for `f` to be a morphism is `\\sim_{I_X} ⊆ \\sim_{I_Y ∘ f}`. By the universal factorization property (Theorem 2.1), this is precisely the necessary and sufficient condition for the existence of a unique map `g: X/{\\sim_{I_X}} → T` such that `I_Y ∘ f = g ∘ q_{I_X}`. □

**Corollary 3.1.4 (Strengthened).** A map `f: X → Y` is a morphism `(X, I_X) → (Y, I_Y)` if and only if there exists a unique map `f_S: X/{\\sim_{I_X}} → Y/{\\sim_{I_Y}}` such that `q_{I_Y} ∘ f = f_S ∘ q_{I_X}`.

*Proof.* Consider the map `q_{I_Y} ∘ f : X → Y/{\\sim_{I_Y}}`. Since `f` is a morphism, `\\sim_{I_X} ⊆ \\sim_{I_Y ∘ f}`. Because `q_{I_Y}` collapses `Y` based on `\\sim_{I_Y}`, we have `\\sim_{I_Y ∘ f} ⊆ \\sim_{q_{I_Y} ∘ f}`. By transitivity, `\\sim_{I_X} ⊆ \\sim_{q_{I_Y} ∘ f}`. Therefore, by the universal property of `q_{I_X}` (Proposition 3.1.3), the map `q_{I_Y} ∘ f` factors uniquely through `q_{I_X}`, yielding the desired unique map `f_S`. □

**Definition 3.1.5 (The Category `Interp`).** Let `\\mathbf{Interp}` be the category whose objects are interpreted systems and whose morphisms are as defined in 3.1.2. Composition is the standard composition of functions, and identities are identity functions.

**Interpretation 3.1.6 (Categorical Transition).** Corollary 3.1.4 provides the crucial insight for the rest of this chapter. It shows that every morphism `f` between interpreted systems `X` and `Y` gives rise to a canonical companion morphism `f_S` between their semantic quotients. This suggests that the process of semantic quotienting is not just an operation on objects, but a functorial construction. The remainder of this chapter is dedicated to formalizing this insight.

### **3.2 The Semantic Quotient Functor**

We now construct the functor that maps each interpreted system to its canonical semantic representation.

**Definition 3.2.1 (The Semantic Quotient Functor).** The **Semantic Quotient Functor**, denoted `SemQuot: \\mathbf{Interp} → \\mathbf{Set}`, is defined as follows:
- **On Objects:** For an object `(X, I)` in `\\mathbf{Interp}`, `SemQuot((X, I)) = X/{\\sim_I}`.
- **On Morphisms:** For a morphism `f: (X, I_X) → (Y, I_Y)`, `SemQuot(f) = f_S`, where `f_S: X/{\\sim_{I_X}} → Y/{\\sim_{I_Y}}` is the unique map whose existence is guaranteed by Corollary 3.1.4.

*Verification that SemQuot is a functor is a straightforward exercise in chasing diagrams and using the uniqueness of the induced maps.*

### **3.3 Representability and Adjunctions (Outline)**

- **The Forgetful Functor:** Define the forgetful functor `U: \\mathbf{Interp} → \\mathbf{Set}` that maps `(X, I)` to `X`.
- **Adjunction Hypothesis:** Investigate if `SemQuot` and `U` form an adjoint pair. It is hypothesized that `SemQuot` is the **left adjoint** to the forgetful functor `U` (`SemQuot ⊣ U`).
- **Proving the Adjunction:** To prove this, we would need to establish a natural isomorphism `\\operatorname{Hom}_{\\mathbf{Set}}(SemQuot(X, I), Y) \\cong \\operatorname{Hom}_{\\mathbf{Interp}}((X, I), U(Y))`.
- **Consequences of Adjunction:** If the adjunction holds, it would be a profound result. It would imply that `SemQuot` preserves all colimits and that `U` preserves all limits. This would formally establish that the semantic quotient is the canonical way to *build* complex semantic systems from simpler ones, providing deep structural insights into the nature of interpreted systems.
