# TrustGraph

## Software Supply Chain Intelligence SDK

**Project type:** Open-source security engineering SDK\
**Primary language:** TypeScript\
**Core focus:** Dependency intelligence, software provenance, SBOM
analysis, policy evaluation, and explainable risk reporting\
**Runtime philosophy:** Deterministic, modular, auditable, and secure by
default\
**Status:** Product and engineering specification

------------------------------------------------------------------------

## 1. Product vision

TrustGraph is a developer-first software supply-chain intelligence SDK
that helps engineering teams understand what enters their software, how
components relate to one another, and what verifiable evidence exists
about those components.

It ingests package manifests, lockfiles, Software Bills of Materials
(SBOMs), package metadata, provenance attestations, and vulnerability
intelligence from configured sources. It normalises that evidence into a
dependency graph, evaluates configurable policies, and produces
explainable findings that can be used locally or in CI.

TrustGraph is not intended to be another vulnerability scanner. Its
value is in connecting evidence from different sources, preserving where
that evidence came from, and explaining why a dependency or build
deserves attention.

### One-line description

> A TypeScript SDK for building explainable software supply-chain
> intelligence from dependency graphs, SBOMs, package metadata, and
> provenance evidence.

### Product positioning

TrustGraph should feel like a reusable security-infrastructure library
that other tools can embed---not a dashboard with a thin scanner behind
it.

The SDK is the product. A CLI and demo interface are supporting
integration surfaces.

------------------------------------------------------------------------

## 2. The problem

Modern applications depend on large, changing ecosystems of open-source
and third-party packages. A package manifest alone does not tell a team
everything it needs to know.

Teams may need to answer:

-   Which components are present, including transitive dependencies?
-   Where did a component enter the dependency graph?
-   Which direct dependencies introduce a particular transitive package?
-   Is the SBOM complete enough for the intended use?
-   Is there a verifiable provenance attestation for an artifact?
-   Does the evidence identify the expected source repository and build
    process?
-   Which known vulnerability records affect the resolved package
    version?
-   Which organisational policies are violated?
-   What evidence supports each finding, and how current is it?

These questions are often answered by separate tools and data sources.
TrustGraph provides a common evidence model and evaluation pipeline so
that teams can reason about the results consistently.

------------------------------------------------------------------------

## 3. Goals and non-goals

### Goals

-   Parse and normalise common package manifests and lockfiles.
-   Ingest and validate CycloneDX and SPDX SBOM documents.
-   Construct a dependency graph with direct and transitive
    relationships.
-   Preserve source and confidence metadata for every important claim.
-   Ingest vulnerability information from configured, documented
    sources.
-   Verify supported provenance attestations using established standards
    and maintained libraries.
-   Evaluate configurable supply-chain policies.
-   Produce explainable, machine-readable findings.
-   Provide a stable TypeScript API and a useful CLI.
-   Integrate into CI without requiring a hosted service.
-   Make analysis reproducible through source snapshots, timestamps, and
    versioned rules.
-   Keep untrusted package metadata and documents isolated from
    execution.

### Non-goals

TrustGraph will not:

-   Execute packages, install scripts, or build targets during analysis.
-   Download and run arbitrary code to inspect a dependency.
-   Claim that the absence of a vulnerability record proves a package is
    safe.
-   Invent provenance when evidence is missing.
-   Treat a package name alone as proof of package identity.
-   Automatically block or modify a project without explicit integration
    policy.
-   Replace a full code scanner, malware sandbox, or incident-response
    platform.
-   Implement custom cryptographic algorithms.
-   Claim to prove that source code is benign.
-   Send project manifests or dependency data to a hosted service by
    default.

------------------------------------------------------------------------

## 4. Intended users and use cases

### Users

-   Application and product security engineers.
-   Platform and developer infrastructure teams.
-   Open-source maintainers.
-   DevSecOps and CI engineering teams.
-   Organisations maintaining internal package policies.

### Use cases

**Dependency inventory**\
Generate a normalised inventory of direct and transitive dependencies
from supported project files.

**SBOM analysis**\
Read an existing CycloneDX or SPDX document, validate its structure, and
map its components into TrustGraph's common model.

**Dependency path analysis**\
Explain how a transitive dependency is reachable from one or more direct
dependencies.

**Explainable remediation**\
For each finding, identify the minimal set of direct-dependency changes
that resolves it. Transitive components can only be fixed by changing
the direct dependencies that introduce them, so naming the responsible
direct dependency is the actionable output.

**Vulnerability enrichment**\
Attach vulnerability records from configured data sources to matching
components, preserving source and freshness information.

**Provenance review**\
Inspect supported provenance attestations and verify their signatures
and claims using established verification tooling.

**Policy enforcement**\
Evaluate rules such as disallowed licences, missing required metadata,
vulnerable dependency versions, or missing provenance for selected
release artifacts.

**CI reporting**\
Return deterministic machine-readable output and a meaningful process
exit code for pipeline integration.

------------------------------------------------------------------------

## 5. Product principles

### Evidence before conclusions

Every finding must be traceable to evidence. TrustGraph must
distinguish:

-   Verified evidence.
-   Source-reported information.
-   Derived analysis.
-   Missing information.
-   Conflicting information.
-   Stale information.

Do not turn unknown values into reassuring defaults.

### Reproducibility

An analysis should record: - TrustGraph version. - Parser and ruleset
versions. - Input file hashes. - Data-source identifiers. - Data
retrieval timestamps. - Configuration hash. - Analysis timestamp.

### Safe handling of untrusted input

Package manifests, lockfiles, SBOMs, metadata, and attestations are
untrusted input. Parse data without executing it.

### Explainable policy decisions

A policy result should state what was evaluated, what evidence was used,
and why the rule passed, failed, or could not be evaluated.

### Local-first operation

Local analysis must work without uploading project data. External
enrichment must be explicitly configured.

------------------------------------------------------------------------

## 6. Core architecture

TrustGraph is organised as a pipeline:

``` text
Project files / SBOM / Attestations / Vulnerability feeds
                         |
                         v
                  Input adapters
                         |
                         v
                Parsing and validation
                         |
                         v
                 Normalised evidence
                         |
                         v
                 Dependency graph
                         |
              +----------+----------+
              |                     |
              v                     v
       Evidence enrichment    Graph analysis
              |                     |
              +----------+----------+
                         |
                         v
                  Policy evaluator
                         |
                         v
               Explainable findings
                         |
             +-----------+-----------+
             |           |           |
             v           v           v
           SDK          CLI        CI output
```

### Package boundaries

  -----------------------------------------------------------------------
  Package                             Responsibility
  ----------------------------------- -----------------------------------
  `@trustgraph/core`                  Domain models, analysis
                                      orchestration, result contracts

  `@trustgraph/parsers`               Manifest, lockfile, and SBOM
                                      adapters

  `@trustgraph/graph`                 Dependency graph construction and
                                      traversal

  `@trustgraph/advisories`            Vulnerability data-source adapters
                                      and matching

  `@trustgraph/provenance`            Supported attestation parsing and
                                      verification integration

  `@trustgraph/policy`                Policy definitions and evaluation

  `@trustgraph/cli`                   Command-line interface
  -----------------------------------------------------------------------

Begin as a pnpm monorepo if package boundaries are useful, but implement
a vertical slice before splitting everything into independently
published packages. Avoid empty packages and premature abstractions.

------------------------------------------------------------------------

## 7. Supported inputs and initial scope

The first release should support a deliberately limited, well-tested
input set.

### Package ecosystems

Recommended first ecosystem: - npm / Node.js projects.

Initial files: - `package.json` - `package-lock.json` -
`pnpm-lock.yaml` - `yarn.lock` (only when parser behaviour can be tested
reliably)

Later ecosystems may include: - Python requirements and lock formats. -
Rust Cargo manifests and lockfiles. - Go module files. - Maven or Gradle
dependency reports.

Do not claim support for a format until the parser handles real fixtures
and documents its limitations.

### SBOM formats

-   CycloneDX JSON.
-   SPDX JSON.

Start with the versions and profiles that can be validated by maintained
specifications and fixtures. Unsupported versions must produce explicit
diagnostics.

### Provenance

Prioritise a documented, interoperable provenance format such as SLSA
provenance and in-toto attestations. Use established verification
libraries or tools. TrustGraph should orchestrate verification and
normalise the results, not create its own cryptographic format.

------------------------------------------------------------------------

## 8. Core data model

### Component identity

A component should not be identified by its display name alone.

Represent identity using the strongest available combination of: -
Package URL (purl), where applicable. - Ecosystem. - Namespace and
package name. - Version. - Qualifiers and subpath, where relevant. -
Source evidence.

Use Package URL conventions where applicable and preserve the original
source identifier.

### Component model

``` ts
export interface Component {
  id: string;
  purl?: string;
  name: string;
  version?: string;
  ecosystem?: string;
  packageType?: string;
  direct: boolean;
  sourceFiles: string[];
  evidence: EvidenceReference[];
}
```

### Dependency edge

``` ts
export interface DependencyEdge {
  from: string;
  to: string;
  relationship: "depends-on" | "provides" | "contains";
  scope?: "runtime" | "development" | "optional" | "unknown";
  sourceFile: string;
}
```

### Evidence model

``` ts
export type EvidenceKind =
  | "manifest"
  | "lockfile"
  | "sbom"
  | "advisory"
  | "provenance"
  | "registry-metadata"
  | "policy";

export interface EvidenceReference {
  id: string;
  kind: EvidenceKind;
  source: string;
  observedAt: string;
  digest?: string;
  confidence: "verified" | "reported" | "derived" | "unknown";
  details?: Record<string, unknown>;
}
```

The evidence model must avoid embedding arbitrary unbounded source
documents in every result. Store references, bounded metadata, and
digests instead.

### Finding model

``` ts
export type FindingSeverity =
  | "info"
  | "low"
  | "medium"
  | "high"
  | "critical";

export type FindingStatus =
  | "confirmed"
  | "potential"
  | "unknown"
  | "suppressed";

export interface Finding {
  id: string;
  ruleId: string;
  title: string;
  description: string;
  severity: FindingSeverity;
  status: FindingStatus;
  componentIds: string[];
  evidenceIds: string[];
  remediation?: string;
  actions?: RemediationAction[];
}

export interface RemediationAction {
  kind:
    | "upgrade-direct-dependency"
    | "remove-dependency"
    | "accept-risk";
  componentId: string;
  targetVersion?: string;
  rationale: string;
}
```

Prefer structured remediation actions over free text where the fix is
mechanical. A finding against a transitive component should identify the
direct dependency to change, not merely restate the advisory.

Severity and status are separate. A severe potential issue is not the
same as a confirmed issue.

------------------------------------------------------------------------

## 9. Major modules

### 9.1 Input adapters

Purpose: - Discover supported project files. - Read input safely. -
Parse without executing scripts or package code. - Identify format and
version. - Emit structured diagnostics.

Requirements: - Enforce file-size limits. - Reject malformed or
unsupported formats clearly. - Avoid path traversal when resolving
files. - Do not follow arbitrary symlinks by default. - Never run
package lifecycle scripts. - Preserve source file references.

### 9.2 SBOM normaliser

Purpose: - Parse CycloneDX and SPDX documents. - Map components into the
common component model. - Map dependency relationships. - Preserve
document metadata and source references. - Report incomplete or
ambiguous records.

Requirements: - Validate supported specification versions. - Preserve
original identifiers. - Avoid silently dropping unknown fields that
could affect interpretation. - Produce diagnostics for unresolved
dependency references. - Do not infer a component version when none is
supplied.

### 9.3 Dependency graph engine

Purpose: - Construct a directed graph of dependency relationships. -
Identify direct and transitive components. - Explain dependency paths. -
Find unreachable or unresolved references. - Support efficient graph
queries.

Core operations:

``` ts
interface DependencyGraph {
  getComponent(id: string): Component | undefined;
  getDependencies(id: string): Component[];
  getDependents(id: string): Component[];
  getPathsTo(componentId: string): string[][];
  getTransitiveDependencies(id: string): Component[];
}
```

Requirements: - Detect cycles and avoid infinite traversal. - Define
deterministic ordering for output. - Handle duplicate package references
carefully. - Preserve edge provenance. - Set graph-size limits for
untrusted input. - Avoid exponential path enumeration; support bounded
path results. - Identify the direct dependencies responsible for
introducing a given transitive component, to support remediation
analysis.

### 9.4 Vulnerability intelligence adapters

Purpose: - Enrich components with vulnerability information from
configured sources. - Normalise identifiers and affected-version
ranges. - Preserve source timestamps and references. - Represent
unavailable and stale intelligence distinctly.

Potential data sources: - OSV.dev API and data. - GitHub Advisory
Database, subject to its access terms and API requirements. - Other
documented vulnerability feeds added through adapters.

Requirements: - Use official source documentation. - Respect rate limits
and terms of use. - Cache responses with explicit freshness metadata. -
Never treat an API failure as "no vulnerabilities." - Match by ecosystem
and package identity, not name alone. - Preserve advisory identifiers
and source references. - Document limitations in affected-version
comparison.

### 9.5 Provenance verification

Purpose: - Parse supported provenance statements and attestations. -
Validate their structure. - Verify signatures and trust claims using
established tooling. - Compare verified claims against expected
repository, artifact, and build identity.

Requirements: - Support a clearly documented initial provenance
format. - Use maintained cryptographic and verification libraries. -
Validate certificate and identity claims according to the selected trust
model. - Distinguish signature validity from trustworthiness of the
signer. - Distinguish verified provenance from missing or unverifiable
provenance. - Do not claim that provenance proves the software is free
of malicious code.

### 9.6 Policy engine

Purpose: - Evaluate organisation-defined rules against the graph and
evidence. - Return pass, fail, or indeterminate outcomes. - Explain each
result.

Initial policy categories: - Vulnerability thresholds. - Disallowed or
unapproved licence identifiers. - Missing required component metadata. -
Required provenance for selected release artifacts. - Disallowed package
sources, where source evidence is available. - Stale vulnerability
intelligence. - Unresolved dependency references.

Example policy:

``` ts
export interface Policy {
  id: string;
  title: string;
  description: string;
  evaluate(context: PolicyContext): PolicyResult;
}

export interface PolicyResult {
  policyId: string;
  status: "pass" | "fail" | "indeterminate";
  message: string;
  findingIds: string[];
}
```

Policies must not confuse missing evidence with a successful check.

### 9.7 Reporting engine

Produce: - JSON output for automation. - Human-readable terminal
output. - Optional Markdown report. - Stable machine-readable finding
codes. - Summary counts by severity and status. - Evidence references
and remediation guidance, including the responsible direct
dependencies. - Per-source coverage accounting: how many components
were actually checked per enrichment source, and which remain unknown.
- Baseline-comparable output so CI can diff a committed report against
a new analysis.

Reports must include tool version, input digests, ruleset version,
source timestamps, and analysis time.

------------------------------------------------------------------------

## 10. Public SDK API

The primary integration should be straightforward.

``` ts
import { TrustGraph } from "@trustgraph/core";

const trustgraph = new TrustGraph({
  projectRoot: process.cwd(),
  sources: {
    advisories: ["osv"],
  },
});

const report = await trustgraph.analyze();

console.log(report.summary);
console.log(report.findings);
```

The actual API must be designed around explicit inputs and testable
adapters. Avoid hidden network calls or implicit filesystem scanning
beyond the configured project root.

An advanced API should permit supplying data directly:

``` ts
const report = await trustgraph.analyze({
  inputs: [
    { type: "sbom", path: "./artifacts/sbom.cdx.json" },
    { type: "lockfile", path: "./package-lock.json" },
  ],
});
```

The API should also support dependency injection for: - File readers. -
Advisory data providers. - Provenance verifiers. - Clock and timestamp
providers. - Logger. - Cache implementation.

This makes tests deterministic and integrations easier.

------------------------------------------------------------------------

## 11. CLI experience

Package: `@trustgraph/cli`

Proposed commands:

``` bash
trustgraph analyze
trustgraph analyze --format json
trustgraph sbom inspect ./sbom.json
trustgraph graph paths <component>
trustgraph explain <component>
trustgraph policy check
trustgraph provenance verify ./attestation.json
trustgraph diff --baseline ./trustgraph-baseline.json
```

CLI requirements: - Clear help and usage output. - Predictable exit
codes. - No network enrichment unless configured or explicitly
requested. - Safe path handling. - JSON output must be valid and
uncontaminated by progress messages. - Support CI-friendly summary
output. - Never print secrets or environment variables.

Suggested exit behaviour: - `0`: analysis completed and no configured
blocking policy failed. - `1`: configured blocking policy failed. - `2`:
invalid input or configuration. - `3`: analysis could not complete
because a required source or operation failed.

Document exact semantics and keep them stable.

------------------------------------------------------------------------

## 12. Functional requirements and acceptance criteria

### FR-01: Manifest and lockfile parsing

-   Parse supported npm project files.
-   Identify direct and transitive components where the format provides
    sufficient information.
-   Preserve version and dependency relationship evidence.
-   Report unsupported or ambiguous records.
-   Never execute package scripts or install dependencies.

### FR-02: SBOM ingestion

-   Accept supported CycloneDX JSON and SPDX JSON versions.
-   Validate required fields and relationships.
-   Normalise components and dependency edges.
-   Report unresolved references and incomplete metadata.
-   Include source document digest in the report.

### FR-03: Dependency graph

-   Build a directed dependency graph.
-   Support direct and transitive queries.
-   Explain paths to a selected component.
-   Handle cycles without hanging.
-   Produce deterministic output for identical inputs.

### FR-04: Vulnerability enrichment

-   Query configured sources only.
-   Match components using ecosystem-aware identifiers.
-   Preserve advisory source, identifier, and retrieval time.
-   Distinguish no matching records from failed or stale source queries.
-   Report coverage explicitly; a failed source degrades coverage rather
    than producing a clean result.
-   Apply bounded timeouts and rate-limit-aware behaviour.

### FR-05: Provenance verification

-   Parse supported attestation formats.
-   Verify using established tooling.
-   Record the verification result and relevant identity claims.
-   Distinguish invalid, untrusted, missing, and unverifiable evidence.
-   Never label an artifact trusted solely because a document exists.

### FR-06: Policy evaluation

-   Support configurable policies.
-   Produce pass, fail, or indeterminate outcomes.
-   Link outcomes to evidence and findings.
-   Keep rule evaluation deterministic.
-   Version the policy set.

### FR-07: Reporting

-   Produce stable JSON output.
-   Include input and configuration digests.
-   Include source freshness and analysis timestamps.
-   Include per-source coverage accounting.
-   Remain stable enough to diff against a committed baseline report.
-   Include actionable diagnostics and responsible direct dependencies.
-   Avoid leaking environment variables, tokens, or unrelated filesystem
    content.

### FR-08: CI integration

-   Provide documented CLI usage.
-   Return stable exit codes.
-   Support machine-readable output.
-   Avoid network access unless explicitly configured.
-   Work in a clean CI environment.

------------------------------------------------------------------------

## 13. Security and privacy design

### Trust boundaries

Treat all of the following as untrusted: - Project manifests. -
Lockfiles. - SBOM documents. - Package registry responses. -
Vulnerability records. - Provenance documents. - CLI arguments. -
Configuration files.

### Required safeguards

-   Parse data; never execute package contents.
-   Apply file-size, component-count, and graph-size limits.
-   Avoid arbitrary filesystem traversal.
-   Validate URLs and restrict network access to configured sources.
-   Apply request timeouts and response-size limits.
-   Avoid logging credentials and sensitive environment data.
-   Keep external enrichment opt-in.
-   Validate schemas before normalisation.
-   Use established cryptographic implementations.
-   Pin and audit development dependencies.
-   Produce reproducible builds where practical.

### Important security distinctions

TrustGraph must explain these separately:

1.  **Known vulnerability status:** Whether configured advisory sources
    report an applicable vulnerability.
2.  **Provenance status:** Whether the available artifact claims can be
    verified against a defined trust policy.
3.  **Package integrity:** Whether an artifact digest matches a trusted
    expected digest.
4.  **Policy status:** Whether the evidence satisfies a configured
    organisational rule.

Passing one category does not imply passing the others.

------------------------------------------------------------------------

## 14. Testing strategy

### Unit tests

-   Manifest and lockfile parser fixtures.
-   SBOM schema validation.
-   Component identity normalisation.
-   Dependency graph traversal.
-   Cycle handling.
-   Vulnerability version-range matching.
-   Policy evaluation.
-   Evidence status semantics.
-   Provenance verification adapter behaviour.
-   Report serialisation.
-   CLI exit-code mapping.
-   Deterministic golden-output regression: identical inputs produce
    byte-identical reports.

### Integration tests

-   Project files to dependency graph.
-   SBOM to normalised evidence.
-   Graph plus advisory data to findings.
-   Provenance evidence to policy result.
-   Full analysis to JSON report.
-   Offline analysis with network disabled.
-   External source timeout and malformed response.

### Fixture strategy

Maintain: - Small valid fixtures. - Large but bounded fixtures. -
Malformed documents. - Missing metadata. - Conflicting component
records. - Cyclic dependency relationships. - Stale advisory data. -
Invalid and unverifiable attestations.

Use synthetic or appropriately licensed fixtures. Do not include real
secrets or private project data.

### CI pipeline

Every pull request should run:

1.  Locked dependency installation.
2.  Formatting check.
3.  Lint.
4.  Type check.
5.  Unit tests.
6.  Integration tests.
7.  Build.
8.  Package and dependency audit.
9.  Fixture and schema validation.
10. CLI smoke tests.
11. Deterministic-output regression tests.
12. TrustGraph self-scan once the CLI is usable (dogfooding).

------------------------------------------------------------------------

## 15. AI engineering harness

AI-assisted implementation should be a visible engineering practice in
the repository.

### `AGENTS.md`

Define: - Product goals and non-goals. - Package boundaries. - Evidence
and trust semantics. - Safe parsing requirements. - No-execution rule. -
TypeScript conventions. - Testing requirements. - Definition of done.

### Skills

Create focused skills:

-   `typescript-sdk-engineering`
-   `sbom-format-analysis`
-   `dependency-graph-engineering`
-   `vulnerability-data-normalisation`
-   `provenance-verification-integration`
-   `security-review`
-   `test-fixture-design`
-   `cli-and-ci-engineering`

### Review personas

**Architecture reviewer** - Checks package boundaries, contracts, and
dependency direction.

**Supply-chain security reviewer** - Checks evidence handling,
provenance assumptions, and trust boundaries.

**Data correctness reviewer** - Checks package identity, version
matching, graph relationships, and source freshness.

**QA reviewer** - Checks malformed input, edge cases, deterministic
output, and failure handling.

**Performance reviewer** - Checks graph complexity, memory use, parsing
limits, and large SBOM behaviour.

### Agent task template

Every implementation task should include: 1. Problem and context. 2.
Scope and explicit non-goals. 3. Input and output contracts. 4. Evidence
semantics. 5. Acceptance criteria. 6. Failure cases. 7. Tests and
fixtures. 8. Documentation updates. 9. Security considerations.

### Learning loop

When an AI agent makes a meaningful recurring mistake: 1. Record the
defect and its impact. 2. Identify whether the cause was missing
context, a weak contract, or missing test coverage. 3. Improve the
relevant instruction or specification. 4. Add a regression test where
appropriate. 5. Record the engineering decision.

Do not solve every issue by adding more prompt text. Improve the design,
contracts, and tests.

------------------------------------------------------------------------

## 16. Technology choices

  -----------------------------------------------------------------------
  Area                                Recommended technology
  ----------------------------------- -----------------------------------
  Language                            TypeScript, strict mode

  Runtime                             Node.js for initial SDK and CLI

  Package manager                     pnpm

  Workspace                           pnpm workspaces

  Testing                             Vitest

  CLI                                 Node.js native APIs or a small CLI
                                      library

  Schema validation                   A maintained validation library at
                                      development/runtime boundary where
                                      justified

  SBOM                                Standards-compliant parsers or
                                      carefully scoped adapters

  Provenance                          Established SLSA/in-toto
                                      verification tooling

  Graph                               Purpose-built typed graph model
                                      initially

  CI                                  GitHub Actions

  Documentation                       Markdown and TypeDoc
  -----------------------------------------------------------------------

Unlike VerityJS, TrustGraph does not need a zero-dependency runtime
requirement. Its security-critical formats and cryptographic
verification should use maintained, standards-compliant implementations
rather than hand-written parsers or cryptography. Keep dependencies
minimal, justified, pinned, and audited.

------------------------------------------------------------------------

## 17. Development roadmap

### Milestone 0 --- Foundations

Deliver: - Repository setup. - Strict TypeScript configuration. - Core
domain types. - Architecture decision records. - Threat model. - CI
foundation.

Exit criteria: - Clean install, lint, typecheck, tests, and build pass.

### Milestone 1 --- npm dependency inventory

Deliver: - `package.json` parsing. - One supported lockfile parser. -
Component normalisation. - Direct/transitive classification where
evidence supports it. - Basic JSON inventory.

Exit criteria: - A real sample project produces a deterministic
dependency inventory without running package code.

### Milestone 2 --- Dependency graph

Deliver: - Graph construction. - Dependency and dependent queries. -
Bounded path explanation. - Cycle detection. - Graph diagnostics.

Exit criteria: - Graph results are deterministic and tested against
complex fixtures.

### Milestone 3 --- SBOM support

Deliver: - CycloneDX JSON ingestion. - SPDX JSON ingestion. -
Schema/version diagnostics. - Mapping to common component model. - Input
digests.

Exit criteria: - Supported fixture suites pass and unsupported versions
are reported clearly.

### Milestone 4 --- Vulnerability enrichment

Deliver: - OSV adapter. - Ecosystem-aware component matching. - Source
freshness metadata. - Bounded caching and timeouts. - Advisory findings.
- Per-source coverage accounting.

Exit criteria: - Offline, stale, failed, and successful source states
are distinguishable.

### Milestone 5 --- Provenance integration

Deliver: - Selected attestation format support. - Established
verification integration. - Verification result model. - Trust-policy
configuration. - Provenance fixtures. - Documented verification depth:
structure, claims, and signature coverage are labelled explicitly.

Exit criteria: - Valid, invalid, untrusted, missing, and unverifiable
cases are distinguished, and the depth of verification performed is
stated rather than implied.

### Milestone 6 --- Policy engine and reports

Deliver: - Policy interface. - Initial policy set. - Explainable
findings with minimal direct-dependency remediation actions. - JSON and
terminal reports with coverage accounting. - Baseline-comparable report
output. - Stable exit codes.

Exit criteria: - Identical inputs and configuration produce
deterministic policy outcomes.

### Milestone 7 --- CLI and CI adoption

Deliver: - CLI commands, including explain and baseline diff. - CI
examples. - Documentation. - Integration examples. - Release workflow. -
TrustGraph self-scan in its own CI (dogfooding).

Exit criteria: - A developer can run TrustGraph against a project
locally and in CI using the documentation.

### Milestone 8 --- Open-source release

Deliver: - README. - API documentation. - Threat model. - Contribution
guide. - Changelog. - Licence. - Versioned package and release notes. -
Demonstration repository.

Exit criteria: - An external developer can understand the evidence
model, integrate the SDK, and reproduce an analysis.

------------------------------------------------------------------------

## 18. Definition of done

A feature is complete only when:

-   Its purpose and non-goals are documented.
-   Inputs are validated and bounded.
-   Evidence origin and freshness are preserved.
-   Unknown states remain explicit.
-   No untrusted code is executed.
-   Unit and integration tests cover success and failure cases.
-   Security implications are reviewed.
-   Output is deterministic where expected.
-   Public types and APIs are documented.
-   CI passes.
-   AI-generated code receives human review.

------------------------------------------------------------------------

## 19. Portfolio presentation

### README opening

**TrustGraph --- Software Supply Chain Intelligence SDK**

A TypeScript SDK for analysing dependency graphs, ingesting SBOMs,
verifying supported provenance evidence, and producing explainable
software supply-chain risk assessments.

Designed for local-first analysis, CI integration, deterministic
reporting, and evidence-driven security decisions.

### Demonstration workflow

A strong demo should show:

1.  A sample Node.js project.
2.  Dependency inventory from its lockfile.
3.  A visual or textual dependency path for a selected package.
4.  An imported SBOM.
5.  Advisory enrichment with source and freshness labels.
6.  Provenance verification results for a sample artifact.
7.  Policy evaluation.
8.  A final JSON report and CI exit result.
9.  A committed baseline report diffed against a new analysis.

Use a clearly labelled synthetic sample project. Do not present
fabricated vulnerability or provenance results as real findings.

### Evidence to publish

-   Architecture diagram.
-   Component and evidence data dictionary.
-   Supported input format matrix.
-   Threat model.
-   Graph algorithm notes and complexity discussion.
-   Parser fixture coverage.
-   Provenance verification design.
-   CI integration example.
-   Reproducible performance benchmarks.
-   Example AI-agent task, review, and regression improvement.
-   Honest capability comparison with existing scanners.

### Suggested CV bullet after completion

> Designed and built TrustGraph, a TypeScript software supply-chain
> intelligence SDK that normalises dependency manifests and SBOMs into
> an evidence-backed dependency graph, integrates vulnerability and
> provenance data sources, and evaluates configurable policies to
> produce explainable CI-ready security reports.

Only claim formats, integrations, verification capabilities, and
performance results that have actually been implemented and tested.

------------------------------------------------------------------------

## 20. Key engineering decisions

  -----------------------------------------------------------------------
  Decision                            Reason
  ----------------------------------- -----------------------------------
  Evidence-centred domain model       Keeps claims traceable and avoids
                                      unsupported conclusions

  npm-first implementation            Makes the first release achievable
                                      and testable

  Standards-based SBOM support        Improves interoperability

  Established provenance verification Avoids inventing security-critical
                                      cryptography

  Local-first analysis                Keeps project data under developer
                                      control

  No package execution                Reduces risk from untrusted project
                                      inputs

  Explicit source freshness           Prevents source failures from
                                      looking like clean results

  Deterministic policy engine         Makes CI decisions reproducible

  Remediation-first findings          Transitive fixes land on direct
                                      dependencies; naming the
                                      responsible direct dependency is
                                      the actionable output

  Baseline-diffable reports           Change over time matters more
                                      than a single snapshot in CI

  CLI as a secondary interface        Demonstrates practical adoption
                                      without making the dashboard the
                                      product

  AI harness                          Demonstrates specification-driven
                                      engineering and disciplined code
                                      review
  -----------------------------------------------------------------------

------------------------------------------------------------------------

## 21. Final direction

TrustGraph should be judged by the quality of its evidence model and the
correctness of its analysis---not by how many vulnerability feeds it
supports or how dramatic its risk score looks.

Build the first release around one ecosystem, reliable dependency graph
construction, one SBOM format, explainable policy evaluation, and
deterministic reporting. Add additional ecosystems, vulnerability
sources, and provenance formats only after the core model is
trustworthy.

**The product is the intelligence engine. The CLI is how developers use
it. The report is how the result is communicated.**
