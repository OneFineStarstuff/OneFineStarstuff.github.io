# Repository Audit — Knowledge-Workflow Mapping and Consolidation Plan
**Account:** github.com/OneFineStarstuff · **Date:** 2026-12-01 · **Scope:** 74 repos, 32 owned (19 private), 42 forks/clones

## Correction to the November audit
The November sweep reported 13 owned repos. That counted public only. The true owned surface is 32, of which 19 are private and therefore invisible to `/users/{owner}/repos`. All consolidation figures below use the corrected set.

## Repos mapped to knowledge workflows

| Workflow | Repos | State |
|---|---|---|
| Governance app + daily dossier | `OneFineStarstuff.github.io` (gien-supervisory-brief: 20-page app, dossier/, docs/) | Active, canonical |
| Governance platform (LLMOps) | `Sentinel-AI-Governance-Platform`, `OmniSentinel_AI_Gov_Platform` | **Duplicated** — near-identical descriptions |
| Governance knowledge hub | `Enterprise-AI-Governance-Hub` | Dormant since June |
| Research synthesis / report generation | `AI-Safety-Report-Generator` | Private, dormant |
| Omni-Sentinel CEE | `TheOneEverAfter`, `Cosmic-Brilliance`, `mm-AI`, `Pinnster` | **4 repos, one README theme** |
| EAIP interoperability | `Hesaitun`, `Pinn` | **Duplicated protocol repos** |
| Agent orchestration / experiments | `agent-dialogue-weave`, `agent-insight-orchestra`, `nexus-agent-comm`, `neural-symphony-pipeline`, `agi-mind-mosaic`, `nexus-forge-guide` | Private, fragmented |
| Evaluation / critique | `blueprint-critique-swarm`, `build-guard`, `first-stride-framework` | Private, fragmented |
| Onboarding / enablement | `cogent-stream`, `The-Living-Brand-Intelligence-Platform` | Private, no CI |
| Notebook research | `Jules-AI`, `San-AI`, `Onefinebot`, `State-of-the-Art`, `Ongoing-Training` | Public, active |
| Identity / about-me | `OneFineStarstuff`, `OneFineStardust` | Profile config |
| Unclassified | `t-ja-t-w-n-fa-n-st-st-f-` (8.1 MB, private, no description), `Secrets` (4.2 MB, private) | Needs triage |

## Findings

**1. The knowledge workflows have no home repo.** Setup, discovery, sanitation, connector-based building and skill creation are served by the agent workspace (`.agents/skills/`, 14 scaffolds) and `/app/notes` (9 notes). None of it is version-controlled or reviewable. This is the largest structural gap: your durable knowledge process is the one asset with no history.

**2. Four repos share one README theme.** `TheOneEverAfter`, `Cosmic-Brilliance`, `mm-AI` and `Pinnster` all describe "Omni-Sentinel Cognitive Execution Environment". Four entry points, one concept, no declared canonical.

**3. Two governance platforms with the same description.** `Sentinel-AI-Governance-Platform` (405 KB) and `OmniSentinel_AI_Gov_Platform` (67 KB) both describe a "governance-first LLMOps platform". The 405 KB one is the descendant; the 67 KB one is a fragment.

**4. Two EAIP repos.** `Hesaitun` (100 KB) and `Pinn` (131 KB) both claim the Enterprise AI Agent Interoperability Protocol.

**5. `Secrets` is a liability by name.** 4.2 MB, private, no description. The November scan of 16 text files found no credential patterns, but a repo named `Secrets` invites the wrong content and the wrong assumptions in any audit.

**6. Dormancy is the norm.** 20 of 32 owned repos last moved in June 2026. Only the governance cluster and the notebooks are live.

**7. No repo carries a knowledge index.** Nothing tells a reader which of 32 repos is current, which is superseded, or which maps to which workflow.

## Consolidation plan

**Phase 1 — declare canon (no deletion).** One `knowledge-ops` repo holding: the 14 skill definitions, note templates, glossary, preferences schema, dossier templates, the `dossier-freshness` validator, and a `KNOWLEDGE_INDEX.md` mapping every workflow to its repo. Add pointer READMEs to superseded repos and archive them, so links never 404.

**Phase 2 — merge duplicates.** `OmniSentinel_AI_Gov_Platform` → `Sentinel-AI-Governance-Platform`. `Pinn` → `Hesaitun`. Of the four CEE repos, pick the one with real history (likely `TheOneEverAfter`) and absorb the rest as branches, archiving the shells with a pointer.

**Phase 3 — retire risk.** Move `Secrets` content into a real secrets manager, then archive the repo. Rename or archive `t-ja-t-w-n-fa-n-st-st-f-` — an unreadable name with 8 MB and no description is invisible to search and hostile to recall.

**Phase 4 — keep alive.** Every active repo gets: a description, topics, CI, and a `Last reviewed:` line in the README. A repo untouched for 180 days gets archived automatically. That single rule is what separates a best-in-class system from a 74-repo attic.

## Target state
Five repos carry the knowledge system: `knowledge-ops` (process and skills), `gien-supervisory` (application and dossiers), `Sentinel-AI-Governance-Platform` (platform), `AI-Safety-Report-Generator` (research), and the profile repo (index). Everything else is either archived with a pointer or explicitly experimental.
