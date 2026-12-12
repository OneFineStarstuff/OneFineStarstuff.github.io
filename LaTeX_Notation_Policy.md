# **Monograph LaTeX Notation Policy and Macro System**

## **1. The Principle: A Two-Layer Macro System**

To ensure absolute notational consistency and facilitate global style changes, this monograph adopts a strict two-layer macro system. This system separates the semantic intent of the author from the final visual representation in the PDF.

- **Layer 1: The Source Layer (Author-Facing).** Authors and editors MUST NOT write raw presentational code (e.g., `\sim_I`, `q_J`) in the main body of the text. Instead, they MUST use the semantic macros defined in this policy (e.g., `\simI`, `\qJ`). The source code should only reflect the mathematical meaning of the objects.

- **Layer 2: The PDF Layer (Presentation-Facing).** A central macro file defines the expansion of the semantic macros into their final visual representation. To change the visual style of a symbol across the entire monograph, only a single line in the macro file needs to be edited. The PDF will only ever contain the fully expanded forms.

This policy enforces a complete and verifiable invariance between the semantic source and the visual output, eliminating the possibility of notational drift or contradiction.

### **2. Notation Policy for `Interp` and `Q`**

| Mathematical Concept         | Semantic Object(s)       | Source Macro(s)        | PDF Output (Expanded)         |
| ---------------------------- | ------------------------ | ---------------------- | ----------------------------- |
| Interpreted System           | `(X, I), (Y, J), (Z, K)` | `(X, I), (Y, J), (Z, K)` | `(X, I), (Y, J), (Z, K)`        |
| Semantic Equivalence Relation | `I` on `X`                 | `\simI`                | `\sim_I`                       |
|                              | `J` on `Y`                 | `\simJ`                | `\sim_J`                       |
|                              | `K` on `Z`                 | `\simK`                | `\sim_K`                       |
| Quotient Map (Projection)    | from `X`                 | `\qI`                   | `q_I`                         |
|                              | from `Y`                 | `\qJ`                   | `q_J`                         |
|                              | from `Z`                 | `\qK`                   | `q_K`                         |
| Quotient Object              | of `X`                   | `X/{\simI}`            | `X/{\sim_I}`                   |
|                              | of `Y`                   | `Y/{\simJ}`            | `Y/{\sim_J}`                   |
|                              | of `Z`                   | `Z/{\simK}`            | `Z/{\sim_K}`                   |
| Semantic Quotient Functor    | `Interp` to `Set`        | `Q`                    | `Q`                           |

### **3. LaTeX Macro Implementation**

Add the following block to the monograph's central style file or preamble. **No other definitions for these symbols are permitted.**

```latex
% --- Monograph Notation Policy: Semantic Objects --- %

% Semantic Equivalence Relations

ewcommand{\simI}{\sim_I}

ewcommand{\simJ}{\sim_J}

ewcommand{\simK}{\sim_K}

% Canonical Quotient Maps

ewcommand{\qI}{q_I}

ewcommand{\qJ}{q_J}

ewcommand{\qK}{q_K}

% Semantic Quotient Functor

ewcommand{\QFunctor}{Q} % Using \QFunctor internally to avoid conflict with potential single-letter macros

```

### **4. Editorial Verification Checklist**

To enforce this policy, editors must verify the following for all submitted chapters:

1.  **No Raw Forms:** The LaTeX source (`.tex` file) must contain **zero** instances of `\sim_I`, `\sim_J`, `q_I`, `q_J`, etc., in the body text. All such symbols must be generated via the approved macros (`\simI`, `\qI`, etc.).
2.  **Correct Macro Usage:** The macros must be used correctly (e.g., `X/{\simI}` not `X/\simI`).
3.  **Functor Consistency:** The semantic quotient functor is to be denoted exclusively by `Q` in the text.
4.  **Mathematical Uniformity:** Verify that definitions and proofs, like those in `SPC_Monograph_Ch3_Revised_With_Macros.md`, are mathematically and typographically uniform, providing a consistent reading experience.
