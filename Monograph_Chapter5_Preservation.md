# **A Foundational Monograph on the Semantic Preservation Calculus**
## **Chapter 5: Preservation and Invariance under Semantic Reflection**

### **Introduction**

In Chapter 4, we established the central structural result of our theory: the existence of an adjunction `Q ⊣ J`, where `Q: \\mathbf{Interp} → \\mathbf{Set}` is the canonical representation functor and `J: \\mathbf{Set} → \\mathbf{Interp}` is the full and faithful inclusion of sets as semantically discrete systems. This proved that the category of semantically discrete systems is a reflective subcategory of `\\mathbf{Interp}`, and that `Q` is the reflector.

This chapter explores the profound consequences of that adjunction. An adjunction is not merely a structural curiosity; it is a machine for translating theorems and structures between categories. We will demonstrate that the semantic reflection `q_I: (X, I) → J(Q(X,I))` is a form of **reflective localization** that preserves exactly the properties of a system that are themselves semantic in nature. We will formalize this through a **Universal Preservation Theorem**, showing that structures, logical predicates, and morphisms all descend canonically to the semantic quotient if and only if they respect the underlying semantic equivalence. This chapter will culminate in proving that the reflector `Q` completes a triad of descent, solidifying its role as the universal tool for canonical reasoning about interpreted systems.

### **5.1 Reflection and Semantic Invariance**

We begin by formalizing what it means for a property or structure attached to a system to be \"semantic\" and proving that these are precisely the structures preserved by the reflection.

**Definition 5.1.1 (Semantic Invariant Structure).** Let `(X, I)` be an interpreted system and `A` be a set of observable values. A **structure** on `(X, I)` is a map `v: X → A`. The structure `v` is a **semantic invariant** (or is **reflection-invariant**) if it is constant on semantic equivalence classes:

`x₁ \simI x₂ \implies v(x₁) = v(x₂)`

This generalizes Definition 2.4.1. A semantic invariant is any property of a state—be it a color, a numerical value, or a logical truth value—that depends only on the state’s meaning.

**Theorem 5.1.2 (The Universal Preservation Theorem, Part I: Structures).** A structure `v: X → A` on an interpreted system `(X, I)` descends to a unique structure `v̄` on its canonical reflection `J(Q(X,I))` if and only if `v` is a semantic invariant.

*Proof.* The canonical reflection of `(X, I)` is the object `J(Q(X,I)) = (X/{\simI}, id_{X/{\simI}})`. A structure on this object is a map `v̄: X/{\simI} → A`. The descent of `v` to `v̄` means that `v = v̄ ∘ q_I`.

`(⇒)` If `v` descends to `v̄`, then `v = v̄ ∘ q_I`. If `x₁ \simI x₂`, then by definition `q_I(x₁) = q_I(x₂)`. Applying `v̄` to both sides gives `v̄(q_I(x₁)) = v̄(q_I(x₂))`, which implies `v(x₁) = v(x₂)`. Thus, `v` is a semantic invariant.

`(⇐)` If `v` is a semantic invariant, then by the Universal Property of the Semantic Quotient (Theorem 2.4.2), it factors uniquely through the quotient map `q_I: X → X/{\simI}`. This unique factorization `v = v̄ ∘ q_I` provides the unique descended structure `v̄: X/{\simI} → A`. □

### **5.2 Preservation of Logical Semantics: The Descent of Truth**

We now apply this preservation principle to the fundamental structure of logical satisfaction.

**Definition 5.2.1 (Logical Predicate and Truth Set).** A **logical predicate** `φ` on a system `(X, I)` corresponds to a **truth set** `T_φ ⊆ X`, which is the set of all states `x ∈ X` for which `φ` is true. The characteristic function `χ_φ: X → {true, false}` is a structure in the sense of Definition 5.1.1.

**Definition 5.2.2 (Reflection-Invariant Predicate).** A predicate `φ` is **reflection-invariant** if its truth value is a semantic invariant. That is, if `x₁ \simI x₂`, then `φ` is true at `x₁` if and only if it is true at `x₂`. This is equivalent to `T_φ` being closed under the equivalence relation `\simI` (i.e., `T_φ` is a union of `\simI`-classes).

**Proposition 5.2.3 (Descent of Truth).** A predicate `φ` on `(X, I)` induces a well-defined predicate `φ̄` on the semantic quotient `X/{\simI}` if and only if `φ` is reflection-invariant.

*Proof.* This is a direct corollary of Theorem 5.1.2. The characteristic function `χ_φ` is a structure that is a semantic invariant if and only if `φ` is a reflection-invariant predicate. By the theorem, this is the necessary and sufficient condition for `χ_φ` to descend to a unique map `χ̄_φ: X/{\simI} → {true, false}`. This descended map `χ̄_φ` is the characteristic function for the induced predicate `φ̄` on the quotient. □

**Interpretation 5.2.4 (Factorization of Truth Morphisms).** The descent of a reflection-invariant predicate `φ` means that the morphism `χ_φ: (X, I) → ({true, false}, id)` in `\\mathbf{Interp}` factors through the unit of the adjunction `q_I`. This factorization, `χ_φ = J(χ̄_φ) ∘ q_I`, is the categorical expression of **truth preservation**. Questions about the truth of `φ` on `X` can be translated perfectly into questions about the truth of `φ̄` on the canonical semantic object `X/{\simI}`.

### **5.3 Functoriality and Reflective Stability: The Descent of Morphisms**

Having established the descent of objects (to their reflections) and predicates (semantic invariants), we complete the triad by formalizing the descent of morphisms, which confirms `Q` as a reflective localization functor.

**Theorem 5.3.1 (The Triad of Descent).** The semantic reflection `Q ⊣ J` provides a canonical **descent system** for all semantically meaningful structures. For any objects and morphisms in `\\mathbf{Interp}`:

1.  **Object Descent:** Every system `(X, I)` is mapped via the unit `q_I` to its canonical reflection `J(Q(X,I))`.
2.  **Predicate (Structure) Descent:** Every semantic invariant structure `v` on `(X, I)` descends uniquely to a structure `v̄` on `J(Q(X,I))`.
3.  **Morphism Descent:** Every semantic morphism `f: (X, I) → (Y, J)` descends uniquely to a morphism `Q(f)` between their reflections, such that `J(Q(f)) ∘ q_I = q_J ∘ f`.

*Proof.* Part 1 is the definition of the reflection. Part 2 is Theorem 5.1.2. Part 3 is the naturality of `q` (Proposition 4.3.1) which defines the action of the functor `Q` on morphisms. □

**Interpretation 5.3.2 (`Q` as a Reflective Localization).** This triad is the defining characteristic of a **reflective localization**. The functor `Q` *localizes* the category `\\mathbf{Interp}` at the class of quotient maps `q_I`, making them isomorphisms in a universal way. Intuitively, it forces all states with the same meaning to be identical, and it does so while preserving all structure (predicates, morphisms) that already respects this identification. The functor `Q` is therefore not just a quotienting tool; it is a universal localization that factors out all purely syntactic variation.

### **5.4 Canonical Reasoning**

The structural results of this chapter provide a powerful methodology for reasoning about interpreted systems.

To prove that a reflection-invariant property `P` holds for an arbitrary interpreted system `(X, I)`, it is sufficient to prove that `P` holds for all *semantically discrete* systems. The Universal Preservation Theorem guarantees that the property descends from `(X, I)` to its canonical reflection `J(Q(X,I))`, which is a semantically discrete system. By proving the theorem in this simpler, canonical setting, the result can be lifted back to the original system.

The adjunction `Q ⊣ J` provides the machinery that makes this style of **canonical reasoning** sound. It confirms that to understand the semantics of all systems, one only needs to understand the category of canonical systems, and the reflector `Q` provides the universal translation guide.
