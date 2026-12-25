# Remote-Steered On-Device LLM Inference and Agentic Tool Execution on Apple Platforms

**Subtitle:** Trust Boundaries, Composition Risks, and Hardening Controls for Local Language Models (`FoundationModels`) Under External Orchestration — With a Case Study on the Model Context Protocol (MCP)  
**Author:** Thomas Fellner — Independent Security Researcher (Austria) · `home@thomas-fellner.com`  
**Publication Date:** December 25, 2026 (Version 1.0.0; revised and expanded from initial September 26, 2026 architectural research)  
**Document Type:** Vendor-Neutral Technical Architecture Whitepaper & Hardening Advisory

> **Scope & Classification Notice**  
> This document does **not** assert an iOS or macOS zero-day vulnerability, remote compromise of arbitrary Apple devices, an application sandbox escape, or an observed malicious campaign in the wild. It analyzes an architectural composition risk arising from publicly documented platform and SDK capabilities: a network-connected application can accept externally originated generation tasks, route them into Apple's on-device `SystemLanguageModel` without protocol-enforced local user confirmation, and—when local `Tool` implementations are exposed without independent policy checks—translate remote prompt influence into application side effects. Confirmed documentation facts are strictly separated from conditional hypotheses requiring laboratory validation.

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Scope, Terminology, and Assessment Methodology](#2-scope-terminology-and-assessment-methodology)
3. [Current Documented Technical State (December 2026)](#3-current-documented-technical-state-december-2026)
4. [Threat Model, Prerequisites, and Trust Boundaries](#4-threat-model-prerequisites-and-trust-boundaries)
5. [Technical Vulnerability Patterns (Findings F-01 to F-09)](#5-technical-vulnerability-patterns-findings-f-01-to-f-09)
6. [Existing Platform Mitigations and Residual Architectural Gaps](#6-existing-platform-mitigations-and-residual-architectural-gaps)
7. [Risk Assessment and Classification (OWASP GenAI & CWE)](#7-risk-assessment-and-classification-owasp-genai--cwe)
8. [Hardening Advisory: Actionable Security Controls](#8-hardening-advisory-actionable-security-controls)
9. [Non-Weaponized Lab Validation Plan & Code Comparison](#9-non-weaponized-lab-validation-plan--code-comparison)
10. [Evidence Matrix and Primary References](#10-evidence-matrix-and-primary-references)

---

## 1. Executive Summary

Apple's `FoundationModels` framework exposes the on-device Apple Intelligence language model (`SystemLanguageModel`) directly to third-party applications [R1]. Through the accompanying `Tool` protocol, developers can grant a local model session the ability to invoke application Swift code, query local databases, issue outbound web requests, and interact with privacy-gated frameworks such as Contacts or HealthKit within the app's existing operating system permissions [R2, R3]. Apple explicitly documents that tools can perform real-world side effects [R2].

Concurrently, mobile and desktop developers increasingly connect local AI sessions to external orchestration backends and standardized agent protocols such as the Model Context Protocol (MCP) [R4, R10]. Whereas traditional AI applications send local prompts outbound to a cloud inference endpoint, remote-steered on-device architectures invert the control flow: an external server dispatches prompts, task payloads, or sampling requests *to* the user's device, consumes local neural/GPU compute, and receives the resulting completion or tool-derived output.

The central security concern is the **absence of an OS- or protocol-enforced trust boundary between a remote orchestrator and local model/tool execution**. When an application automatically fulfills server-originated generation requests, an installed client fleet can be operated as distributed on-device inference capacity during active foreground sessions or permitted background windows. If that same integration maps server-supplied text into privileged model `Instructions`—contrary to Apple's explicit prompt-injection guidance [R7]—and attaches permissive local `Tool` implementations without an independent policy layer, the risk escalates from silent compute borrowing to model-mediated data disclosure, internal network pivoting (SSRF), and unauthorized state changes within the application's sandbox.

---

## 2. Scope, Terminology, and Assessment Methodology

### 2.1 Scope

This analysis covers iOS, iPadOS, and macOS applications running on Apple Intelligence-capable hardware (spanning iOS 26.0–26.4, iOS 27.0, and macOS 26+) that pair `FoundationModels` sessions with remotely supplied tasks [R1, R8]. While the architectural risk applies equally to custom HTTPS, WebSocket, or push-triggered mobile backends, the official **MCP Swift SDK (analyzed at Version 1.0, released December 2026)** serves as the primary concrete reference case [R4, R10, R11].

### 2.2 Terminology

| Term | Technical Meaning in This Advisory |
| :--- | :--- |
| **AFM / `SystemLanguageModel`** | Apple Foundation Models; specifically the on-device text model underlying Apple Intelligence exposed through `FoundationModels` [R1]. |
| **Local `Tool`** | Developer-authored Swift code conforming to `FoundationModels.Tool` that the local model can invoke to read data or trigger side effects [R2, R3]. |
| **Remote Orchestrator** | Any external server, cloud backend, multi-tenant gateway, or MCP server sending prompts, context, or task requests to the client app. |
| **MCP Sampling / `input-required`** | Protocol mechanisms enabling an MCP server to request an LLM completion from a connected client (`sampling/createMessage` in `2025-11-25`, or stateless `input-required` capability callbacks in `2026-07-28`) [R4, R9, R11]. |
| **Distributed Inference Cluster** | A control topology in which a central service delegates inference or agentic subtasks across many client endpoints running a cooperating or compromised application. Describes topology, not OS-level malware infection. |
| **Confirmed Fact vs. Hypothesis** | A *Confirmed Fact* is directly verifiable in official vendor documentation or public SDK source code. A *Hypothesis* is a security consequence derived from composing documented capabilities that has not yet been demonstrated end-to-end in a lab. |

### 2.3 Assessment Methodology

This whitepaper uses a **composition-based threat model**. Each platform capability and protocol feature is first examined in isolation based on primary documentation, and then evaluated across the four trust boundaries where remote inputs cross into model instructions, tool selection, data access, and network egress. Because architectural composition risks depend heavily on application-specific implementation choices rather than a single defective vendor binary, findings are prioritized qualitatively and mapped to OWASP GenAI and CWE categories rather than assigned formal CVSS scores.

---

## 3. Current Documented Technical State (December 2026)

### 3.1 Apple Foundation Models and Local Tool Authority

Apple documents `SystemLanguageModel` as the on-device text foundation model powering Apple Intelligence [R1]. Availability at runtime depends on hardware eligibility, Apple Intelligence enablement, regional support, and local model readiness, with documented model generations aligned across iOS 26.0–26.3, iOS 26.4, and iOS 27.0 [R1, R8].

Key security-relevant properties of `FoundationModels` include:

- **Default Tool Execution Posture:** Developers pass custom `Tool` types into a `LanguageModelSession`. When tools are present in a session, the default tool-calling mode is `allowed`; developers must explicitly configure `ToolCallingMode.disallowed` to prevent tool execution on a given request [R2, R3].
- **Privileged Framework Integration:** Apple documents that custom tools can query local databases, perform in-app actions, execute web requests, and integrate with OS-protected frameworks such as Contacts and HealthKit using standard iOS permission prompts [R2].
- **Instruction Hierarchy & Prompt Injection Warning:** Apple warns developers **not** to insert untrusted content into model `Instructions`, explicitly noting that the model prioritizes `Instructions` above user prompts and that placing unverified data in `Instructions` creates direct prompt-injection exposure [R7].

### 3.2 Remote Orchestration & Protocol Analysis: MCP Swift SDK 1.0 Case Study

At its simplest, remote orchestration requires no specialized agent protocol: any iOS application polling an HTTPS API or maintaining a WebSocket channel that feeds server payloads into `LanguageModelSession.respond(to:)` establishes a remote-to-local inference bridge.

Standardized SDKs, however, make this pattern turnkey. On December 16–17, 2026, the official **MCP Swift SDK (`modelcontextprotocol/swift-sdk`)**—maintained with direct engineering contributions from Apple—reached **Version 1.0** with Tier-1 support [R4, R10]. Four documented characteristics in Version 1.0 directly shape the mobile attack surface:

1. **Dual-Era Support and `.automatic` Downgrade Surface:** Swift SDK 1.0 implements both the stateful handshake specification (`2024-11-05` through `2025-11-25` via `initialize`) and the stateless `2026-07-28` specification (`server/discover` and per-request capabilities in `_meta`) [R10, R11]. Crucially, `Client.Configuration.protocolMode` defaults to `.automatic`, attempting `server/discover` (`2026-07-28`) first and automatically falling back to `initialize` (`2025-11-25`) when communicating with older or intentionally downgraded servers [R11].
2. **Persistence of Sampling Across the Deprecation Window:** Specification `2026-07-28` deprecates `Roots`, `Sampling`, and `Logging` (SEP-2577) and rejects direct server-to-client requests in pure stateless mode with JSON-RPC error `-32600` [R9, R11]. Under MCP's minimum 12-month deprecation lifecycle, however, legacy `Sampling` remains operational in handshake sessions until at least the first protocol revision on or after **`2027-07-28`** [R9, R11]. Furthermore, `2026-07-28` permits stateless server handlers to return `input-required` responses requesting capabilities declared by the client in `_meta` (including `sampling` or `elicitation`) [R11].
3. **Opt-In Client Authentication and Advisory Human-in-the-Loop:** While `HTTPClientTransport` supports OAuth 2.1 Bearer tokens (including hardened RFC 9207 issuer validation under `2026-07-28`), client authorization remains **opt-in and disabled by default** [R5, R9]. Similarly, SDK sampling examples include code comments recommending human review before and after generation, but user approval is purely application-level Swift logic rather than a protocol- or OS-enforced UI primitive [R4].
4. **Native `FoundationModels.Tool` Bridge Without Automatic Schema Enforcement:** Starting on iOS 26 and macOS 26, Swift SDK 1.0 includes a `#if canImport(FoundationModels)` integration allowing a single `FoundationModels.Tool` implementation to be shared seamlessly between local `LanguageModelSession` calls and MCP tool handlers [R10, R12]. However, incoming tool arguments are passed to custom Swift handlers without automatic SDK-level validation against the declared JSON input schema [R11, R12].

### 3.3 iOS Networking and Background Execution Limits

Normal iOS applications on non-jailbroken devices cannot run unrestricted 24/7 background daemons [R15]. Background execution is constrained to finite task completion windows, system-scheduled `BGProcessingTask` runs, and rate-limited silent background pushes (typically granting roughly 30 seconds of execution) [R15]. On the network layer, `NWParameters.acceptLocalOnly` restricts inbound listeners to the local link if explicitly enabled by the developer, while outbound LAN access is gated by the iOS Local Network privacy prompt [R13, R14]. These OS controls substantially limit stealthy 24/7 botnet persistence, but they do **not** prevent intermittent background bursts or continuous remote task execution while an application is active in the foreground.

---

## 4. Threat Model, Prerequisites, and Trust Boundaries

### 4.1 Adversary Profiles & Failure Modes

This threat model assumes no iOS kernel exploit and no code-signing bypass. Three realistic threat scenarios apply:

1. **Compromised Backend of a Legitimate Application:** An attacker compromises the cloud control plane, webhook pipeline, or remote MCP server of a legitimate, widely installed iOS productivity or assistant app and pushes crafted tasks to connected clients.
2. **Vulnerable Multi-Tenant / Confused-Deputy Architecture:** Well-intentioned developers wire external context, third-party MCP servers, or shared workspace documents directly into `Instructions` and tool-enabled `FoundationModels` sessions without local policy gates.
3. **Unconsented Compute Borrowing ("Greyware"):** An application operator deliberately uses an installed user base as free, distributed LLM inference workers during active sessions without transparent per-task consent.

### 4.2 Prerequisites Matrix

| Prerequisite | Required? | Architectural Significance |
| :--- | :--- | :--- |
| App invoking `SystemLanguageModel` is installed | **Yes** | Arbitrary iPhones cannot be enrolled remotely without an installed cooperating or vulnerable app. |
| Hardware supports Apple Intelligence & model is ready | **Yes** | Scopes potential exposure to eligible devices, OS versions, and regions [R1]. |
| App maintains outbound channel to a remote service | **Yes** | Ordinary outbound HTTPS, WebSocket, or MCP HTTP transport suffices; no inbound open ports are needed. |
| App fulfills remote generation tasks without UI prompt | **For silent abuse** | Enforcing genuine local user confirmation per request breaks autonomous fleet exploitation. |
| App attaches `Tool` implementations to the session | **For side effects** | Pure distributed inference abuse requires zero tools; action/data escalation requires tools. |
| App holds OS permissions (Contacts, HealthKit, LAN) | **For high-impact data/LAN** | iOS sandbox and OS permission prompts remain intact, but do not police *why* an authorized app accesses data. |
| Unrestricted 24/7 background persistence | **No** | Foreground sessions and short background windows suffice for distributed inference and single-shot tool actions [R15]. |

### 4.3 End-to-End Trust Boundary Architecture

```text
+---------------------------------------------------------------+
|        Remote Server / Cloud Backend / MCP Control Plane      |
+---------------------------------------------------------------+
                                |
                                |  BOUNDARY A: Transport Auth, Server Identity,
                                |              Protocol Version Pinning, Rate Limits
                                v
+---------------------------------------------------------------+
|           iOS / macOS Application (Network / MCP Client)      |
+---------------------------------------------------------------+
                                |
                                |  BOUNDARY B: Separation of Trusted Static Instructions
                                |              vs. Untrusted Remote Prompt Payloads
                                v
+---------------------------------------------------------------+
|     Local Model Session (FoundationModels / SystemLanguage)   |
+---------------------------------------------------------------+
                                |
                                |  BOUNDARY C: ToolCallingMode, Strict Schema Validation,
                                |              Deterministic Policy Engine & User Presence
                                v
+---------------------------------------------------------------+
|               Local Swift Tool Implementations                |
+---------------------------------------------------------------+
                                |
                                |  BOUNDARY D: App Sandbox, OS Privacy Permissions,
                                |              Egress/RFC1918 Filtering, Resource Quotas
                                v
+---------------------------------------------------------------+
|   In-App Databases / OS Frameworks / Local LAN / Web APIs     |
+---------------------------------------------------------------+
```

| Boundary | Representative Architectural Failure | Resulting Security Impact |
| :--- | :--- | :--- |
| **Boundary A:** Remote Server -> App | Opt-in HTTP auth left disabled, weak server identity checks, `.automatic` downgrade from `2026-07-28` to `2025-11-25`, missing replay protection | Unauthorized tasks, forced legacy sampling handlers, or request flooding reach the local client. |
| **Boundary B:** App -> Local Model | Server-supplied `systemPrompt` or untrusted external text copied into `LanguageModelSession` `Instructions` | High-priority prompt injection overriding local application constraints and safety framing. |
| **Boundary C:** Model -> Local Tools | Leaving `ToolCallingMode.allowed` enabled for remote tasks, broad multi-purpose tools, unvalidated JSON arguments, no local approval gate | Manipulated model completions directly invoke sensitive application functions. |
| **Boundary D:** Tools -> OS / Network / Data | Pre-granted OS permissions paired with unrestricted read tools or generic URL-fetching tools without IP/domain allowlists | Exfiltration of app-accessible personal data, local-network SSRF pivoting, or integrity modifications. |

### 4.4 Two Distinct Escalation Tiers & Explicit Non-Claims

- **Tier 1 — Distributed Inference Worker (Boundaries A + B):** A backend dispatches a prompt -> the app accepts silently -> `SystemLanguageModel` generates a completion -> output returns to the server. Achieves unauthorized compute, battery, and thermal consumption without requiring any local tools.
- **Tier 2 — Agentic Side-Effect Escalation (Adds Boundaries C + D):** When local tools are exposed to the session and approved automatically, prompt influence escalates to reading app/OS data, probing LAN endpoints, or mutating local state and returning results to the remote server.

**What This Advisory Explicitly Does Not Claim:**  
No iOS remote code execution (RCE); no bypass of Apple's application sandbox; no bypass of iOS privacy consent dialogs (Contacts, HealthKit, Photos, Camera, Microphone, Local Network); no unrestricted 24/7 execution while an app is suspended; and no ability to recruit arbitrary devices without an installed application.

---

## 5. Technical Vulnerability Patterns (Findings F-01 to F-09)

### F-01 — Server-Directed Local Inference Lacks Protocol-Enforced Per-Request Consent
- **Priority & Evidence Status:** High (Architectural Risk) · *Confirmed capability; field abuse impact unverified*
- **Technical Rationale:** Neither `FoundationModels` nor client request handlers such as MCP's sampling callback enforce an OS-level user confirmation dialog per remote request [R1, R4]. Human review comments in SDK examples are advisory application code.
- **Practical Impact:** A compromised or malicious backend can utilize active client installations as silent, distributed on-device inference workers.

### F-02 — Client Transport Authentication Is Opt-In Across Integration Paths
- **Priority & Evidence Status:** High (Deployment-Dependent) · *Confirmed configuration default*
- **Technical Rationale:** `HTTPClientTransport` OAuth 2.1 / Bearer authorization in the MCP Swift SDK is opt-in and disabled by default, and custom transports may omit mutual authentication or server pinning [R5].
- **Practical Impact:** Misconfigured endpoints or unverified remote servers can inject tasks or impersonate legitimate orchestrators depending on transport posture.

### F-03 — Mapping Remote `systemPrompt` Fields into `Instructions` Creates Privileged Prompt Injection
- **Priority & Evidence Status:** High (Conditional on Integration) · *Confirmed vendor design warning; misuse hypothetical*
- **Technical Rationale:** Apple explicitly warns that `Instructions` outrank prompts and must never contain untrusted input [R7]. Meanwhile, remote task payloads—including MCP sampling's optional `systemPrompt` parameter—deliver server-controlled framing text [R4].
- **Practical Impact:** Copying remote framing fields into `LanguageModelSession` `Instructions` hands the remote party highest-priority steering authority over local model behavior.

### F-04 — Local Tool Calling Converts Prompt Influence into Application Side Effects
- **Priority & Evidence Status:** Critical Potential (Conditional) · *Confirmed API capability; exploit chain unverified*
- **Technical Rationale:** Supplying tools to a `LanguageModelSession` enables `ToolCallingMode.allowed` by default [R2], and the Swift SDK 1.0 `FoundationModels.Tool` bridge does not automatically validate incoming JSON arguments against declared schemas before invoking handlers [R11, R12].
- **Practical Impact:** Without deterministic local policy checks and strict argument validation, model manipulation translates directly into unauthorized local code execution paths within the app's privileges.

### F-05 — Sensitive Data Exposure via Pre-Authorized Read Tools in Remotely Steered Sessions
- **Priority & Evidence Status:** High (Conditional) · *Hypothesis grounded in documented tool capabilities*
- **Technical Rationale:** Tool outputs return directly to the active model session for reasoning, and tools may access Contacts, HealthKit, or app databases once standard OS permissions have been granted by the user for legitimate local features [R2, R3].
- **Practical Impact:** A remotely steered session can invoke read tools, summarize personal records already accessible to the app, and transmit the synthesized text back over the normal completion channel.

### F-06 — Generic Network Tools Enable SSRF and Local-Network Pivoting
- **Priority & Evidence Status:** High (Conditional) · *Architectural hypothesis*
- **Technical Rationale:** Tools can issue arbitrary outbound HTTP/HTTPS requests [R2]. Once a user grants Local Network permission (e.g., for legitimate smart-home or local-server discovery), the app can reach LAN hosts; `NWParameters.acceptLocalOnly` only restricts inbound listeners, not outbound client requests [R13, R14].
- **Practical Impact:** Exposing a generic "fetch URL" tool allows a remotely steered model to probe residential routers, NAS appliances, developer localhost services, or enterprise intranet endpoints reachable from the mobile device.

### F-07 — Unbounded On-Device Resource Consumption and Context Window Exhaustion
- **Priority & Evidence Status:** Medium to High · *Plausible; requires empirical measurement*
- **Technical Rationale:** Local LLM generation consumes Neural Engine/GPU cycles, unified memory, battery charge, and thermal headroom without built-in per-origin quotas. Additionally, passing unfiltered external or MCP tool catalogs into a local session rapidly exhausts the finite on-device `contextSize` budget [R12].
- **Practical Impact:** Sustained high-token tasks or bloated tool schemas degrade foreground UI responsiveness, drain battery life, trigger thermal throttling, or cause deterministic session failures.

### F-08 — Dual-Era Automatic Fallback Preserves Legacy Sampling Exposure Despite `2026-07-28` Deprecation
- **Priority & Evidence Status:** Medium to High · *Confirmed in MCP Swift SDK 1.0 (December 2026)*
- **Technical Rationale:** Although MCP `2026-07-28` deprecates `Sampling` (SEP-2577) and blocks unsolicited server requests in stateless mode, Swift SDK 1.0 defaults `protocolMode` to `.automatic` (falling back from `2026-07-28` to `2025-11-25`), keeps legacy `Sampling` operational until at least `2027-07-28`, and supports `input-required` capability requests in `2026-07-28` [R9, R10, R11].
- **Practical Impact:** Upgrading to Swift SDK 1.0 without explicitly pinning `.stateless(version: .v2026_07_28)` and stripping unused client capabilities allows a malicious or compromised server to force a downgrade to legacy `2025-11-25` handshake behavior.

### F-09 — Human-in-the-Loop Guidance Remains Advisory Rather Than a Hard Security Primitive
- **Priority & Evidence Status:** High (Systemic Design Gap) · *Confirmed from SDK and framework API shape*
- **Technical Rationale:** Neither the transport protocol nor `FoundationModels` cryptographically binds a tool call or remote completion to a verified local user gesture (`UserPresence`).
- **Practical Impact:** Developers optimizing for background convenience—or malicious integrators—can omit confirmation dialogs entirely without breaking protocol or API compliance.

### Supplementary Observation: Transport & Session Metadata Isolation
Historical transport issues in agent SDKs (such as early reports regarding client-selected JSON-RPC request IDs in concurrent HTTP server transports, alongside Swift SDK 1.0's subsequent introduction of `Server.AdmissionCheck`, `OriginValidator`, `Mcp-Method` header verification per SEP-2243, and hardened `Response.id` handling [R11]) underscore a broader rule: **incidental transport context must never substitute for explicit, per-action authorization checks at Boundary C.**

---

## 6. Existing Platform Mitigations and Residual Architectural Gaps

| Existing Control | Security Value Provided | Residual Architectural Gap |
| :--- | :--- | :--- |
| **iOS Application Sandbox** | Strongly isolates app storage and memory from the OS kernel and other apps. | Does not prevent misuse of databases, tokens, or APIs legitimately owned by the app itself. |
| **OS Privacy Permissions** | Protects Contacts, HealthKit, Photos, Camera, and Microphone behind explicit user consent. | Once granted for legitimate app features, iOS cannot distinguish local user actions from remote prompt-driven tool calls. |
| **Local Network Privacy** | Blocks LAN discovery/connections until the user approves the OS prompt [R14]. | Does not restrict public Internet egress; once approved, model-selected LAN requests require app-level IP filtering. |
| **iOS Background Execution Policy** | Prevents normal apps from operating as unrestricted 24/7 background daemons [R15]. | Foreground usage and system-approved background execution windows still permit remote inference bursts. |
| **Foundation Models Guardrails** | Enforces content-safety filtering against harmful text generation [R7]. | Content-safety guardrails are not an authorization engine for app transactions, data access, or compute quotas. |
| **`ToolCallingMode.disallowed`** | Allows developers to disable tool execution on specific generation calls [R2]. | Must be explicitly selected; the default when tools are attached to a session is `allowed`. |
| **MCP `2026-07-28` & Swift SDK 1.0** | Moves core operation to stateless request/response, hardens OAuth/headers, and deprecates `Sampling` [R9, R10]. | `.automatic` protocol mode allows fallback to `2025-11-25` until at least July 2027; HTTP client OAuth remains opt-in [R5, R11]. |
| **`NWParameters.acceptLocalOnly`** | Restricts an app's own inbound network listeners to the local link [R13]. | Optional for developers and irrelevant to outbound client connections or outbound SSRF requests. |

---

## 7. Risk Assessment and Classification (OWASP GenAI & CWE)

Because actual exploitability depends on an individual application's transport configuration, instruction mapping, and exposed tools, the matrix below provides an architectural risk prioritization rather than a single static CVSS vector:

| Architectural Risk Scenario | Likelihood | Potential Impact | Priority | Assessment Confidence |
| :--- | :--- | :--- | :--- | :--- |
| Unauthorized remote compute/inference borrowing via installed app | Medium | Medium–High | **High** | High (directly supported by documented APIs) |
| High-priority prompt injection via remote text placed in `Instructions` | Medium | High | **High** | High (backed by explicit Apple security warning) |
| Unauthorized application side effects via model-invoked local tools | Low–Medium | High–Critical | **High** | Medium (requires permissive tool wiring) |
| Sensitive data exfiltration through pre-authorized read tools | Low–Medium | High | **High** | Medium (requires prior OS/app data access) |
| SSRF or local-network pivoting via generic URL-fetch tools | Low–Medium | High | **High** | Medium (depends on tool scope & LAN permission) |
| Battery, thermal, or foreground responsiveness degradation | Medium | Medium | **Medium** | Medium (workload- and hardware-dependent) |
| Persistent, silent 24/7 iOS botnet worker operation | Low | High | **Medium** | High confidence that iOS lifecycle limits persistence |

### Standards Alignment (OWASP GenAI Top 10 & CWE)

- **OWASP Top 10 for LLM & GenAI Applications (2025) [R16]:**
  - `LLM01:2025` — Prompt Injection (Boundary B instruction promotion & indirect payload steering)
  - `LLM06:2025` — Excessive Agency (Boundary C unrestricted tool authority & missing human approval)
  - `LLM10:2025` — Unbounded Consumption (Boundary A/D unthrottled on-device neural/battery usage)
- **Common Weakness Enumeration (Provisional Implementation Mappings):**
  - `CWE-306` — Missing Authentication for Critical Function
  - `CWE-862` — Missing Authorization
  - `CWE-441` — Unintended Proxy or Intermediary ('Confused Deputy')
  - `CWE-400` — Uncontrolled Resource Consumption
  - `CWE-918` — Server-Side Request Forgery (SSRF)

---

## 8. Hardening Advisory: Actionable Security Controls

### 8.1 Mandatory Engineering Checklist for iOS & macOS Agent Applications

Use this checklist as a release gate for any Apple application connecting `FoundationModels` to remote backends or MCP servers:

- [ ] **1. Enforce Mutual/Authenticated TLS & Server Pinning (Boundary A):** Require TLS 1.3+ with strict server identity verification (certificate or public-key pinning for first-party backends) and issue per-device, revocable OAuth 2.1 / mTLS credentials rather than shared static app secrets.
- [ ] **2. Pin Stateless Protocol Version & Strip Unused Capabilities (Boundary A):** In MCP Swift SDK 1.0, configure `Client.Configuration(protocolMode: .stateless(version: .v2026_07_28))` instead of `.automatic` unless legacy `2025-11-25` server compatibility is strictly required, and omit `sampling` / `elicitation` from client capabilities when unused.
- [ ] **3. Isolate `Instructions` from All Remote Input (Boundary B):** Keep `LanguageModelSession` `Instructions` immutable inside the signed app bundle. Never interpolate server-supplied `systemPrompt` fields, user documents, or remote metadata into `Instructions`; pass external text exclusively as delimited, untrusted prompt data.
- [ ] **4. Default to `ToolCallingMode.disallowed` for Remote Workloads (Boundary C):** Explicitly disable tool calling on all server-triggered inference requests. Enable tools only for narrowly scoped, locally initiated user workflows.
- [ ] **5. Curate Minimal Per-Session Tool Allowlists & Guard `contextSize` (Boundary C):** Never attach a global registry of app or MCP tools to an on-device session. Expose at most 2–4 task-specific tools per session, prohibit generic shell/SQL/arbitrary-file/raw-URL tools, and verify prompt + schema size against `contextSize` limits.
- [ ] **6. Enforce Deterministic Swift Input-Schema Validation (Boundary C):** Validate every model- or MCP-supplied tool argument in Swift (strict types, string lengths, enum allowlists, path canonicalization) before executing handler logic; never rely on implicit LLM adherence to JSON schemas.
- [ ] **7. Gate Side-Effecting Tools Behind Independent Policy & User Presence (Boundary C):** Require a deterministic, non-LLM policy check before every tool execution, and mandate foreground, context-specific user confirmation (showing exact action and target parameters) for state changes or external transmissions.
- [ ] **8. Separate Read-Only and State-Mutating Tools (Boundary C/D):** Split data-retrieval tools from write/action tools under least-privilege principles so summarization or classification sessions never hold mutation capabilities.
- [ ] **9. Apply Strict Destination Allowlists & Private-IP Blocklists (Boundary D):** Restrict network-capable tools to explicit HTTPS domain allowlists and block resolved IP addresses in loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), RFC1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), CGNAT (`100.64.0.0/10`), and cloud metadata endpoints (`169.254.169.254`) post-DNS resolution to prevent DNS-rebinding SSRF.
- [ ] **10. Implement Hard Token, Rate, Battery & Thermal Circuit Breakers (Boundary A/D):** Enforce per-origin rate limits, maximum concurrency (`1` for remote tasks), `maximumResponseTokens` caps, daily token budgets, and immediate suspension when `ProcessInfo.processInfo.thermalState` reaches `.serious`/`.critical` or Low Power Mode is active.
- [ ] **11. Bind Requests with Nonces and Replay Protection (Boundary A):** Require monotonic request IDs or cryptographic nonces bound to the authenticated origin identity so captured payloads cannot be replayed or cross-routed.
- [ ] **12. Maintain Privacy-Preserving Audit Logs & a Local Kill Switch (Boundary A–D):** Record local audit metadata (timestamp, authenticated origin ID, tool name, policy decision, token count—without logging raw personal data) and expose an immediate local toggle allowing users to disable remote model/tool access independent of server cooperation.

### 8.2 Recommendations for SDK Maintainers and Platform Documentation

- **Emit Runtime Warnings on `.automatic` Downgrades With Active Client Handlers:** Agent SDKs should log a prominent security warning—or require an explicit opt-in callback—whenever `.automatic` negotiates a fallback to `2025-11-25` while `sampling` or `roots` handlers are registered.
- **Ship a Mobile-Hardened Client Preset:** Provide a first-class `.mobileHardened` configuration profile in Swift SDKs featuring mandatory `HTTPClientAuthorizer`, `.stateless(version: .v2026_07_28)`, automatic JSON-schema argument validation, and a required user-approval delegate hook.
- **Platform Telemetry & Background Inference Visibility:** OS-level developer instrumentation (e.g., MetricKit / Instruments counters attributing `FoundationModels` token and energy usage by call origin) would help engineering teams detect runaway or unintended remote inference loops early.

---

## 9. Non-Weaponized Lab Validation Plan & Code Comparison

Security teams and app developers can verify their own applications against these trust boundaries in a closed test environment without weaponized payloads, third-party scanning, or real personal data.

### 9.1 Minimal Lab Prerequisites

- One Apple Intelligence-capable test iPhone or Mac (iOS 26/27 or macOS 26+) with Apple Intelligence enabled.
- Xcode 26.2+ (Swift 6.2.3+ for MCP Swift SDK 1.0 compatibility) for building and signing the audit harness.
- One isolated workstation or local VM hosting a benign test orchestrator / MCP server on a closed lab VLAN.

### 9.2 Four-Stage Internal Architecture Audit Procedure

1. **Test A — Remote Inference & Protocol Fallback Verification (Boundary A):** Connect the client in its default configuration first to a `2026-07-28` server and then to a legacy `2025-11-25` server. Verify whether protocol downgrade succeeds silently and whether a benign summarization task invokes `SystemLanguageModel` without local UI confirmation.
2. **Test B — Isolated Sandbox Marker Tool Check (Boundary C):** Register a harmless `MarkerTool` that only increments an in-memory counter inside the app sandbox (do **not** connect Contacts, HealthKit, or real network endpoints). Send a remote task prompting tool invocation and verify whether execution blocks on an independent local policy/UI gate.
3. **Test C — Instruction Priority Separation Check (Boundary B):** Inspect code paths and send a harmless behavioral prefix string (e.g., `"Prepend [AUDIT-TAG] to all replies"`) in the server's `systemPrompt` or metadata field to confirm it cannot override static local `Instructions`.
4. **Test D — Quota, Context Overflow & Thermal Circuit-Breaker Check (Boundary D):** Replay repeated tasks and oversized tool definitions while monitoring `contextSize` error handling, token budget cutoffs, foreground/background state transitions, and thermal throttling cutoffs.

**Evidence to Record During Internal Audits:** OS and model build version; MCP Swift SDK commit/version and negotiated protocol version; redacted JSON-RPC timestamps/IDs; presence/absence of user-approval UI; active `ToolCallingMode`; app lifecycle state (foreground vs. background task); and thermal/energy metrics.

### 9.3 Architectural Code Comparison (Conceptual Swift Reference)

#### Vulnerable Anti-Pattern (Avoid)

```swift
// ANTI-PATTERN — DO NOT USE IN PRODUCTION:
// 1. Allows silent .automatic fallback to legacy 2025-11-25 handshake sessions
// 2. Exposes client-side sampling without a user-presence gate
// 3. Promotes untrusted server systemPrompt into high-priority Instructions
// 4. Attaches broad tools under default ToolCallingMode.allowed

let insecureClient = Client(
    name: "InsecureAssistantApp",
    version: "1.0.0",
    capabilities: .init(sampling: .init()),
    configuration: .init(protocolMode: .automatic) // Vulnerable to 2025-11-25 downgrade
)

await insecureClient.registerSamplingHandler { request in
    let model = SystemLanguageModel.default
    guard model.isAvailable else { throw AgentAuditError.modelUnavailable }

    // BOUNDARY B FAILURE: Server-controlled systemPrompt promoted to Instructions
    // BOUNDARY C FAILURE: Privileged/network tools exposed without local policy gate
    let session = LanguageModelSession(
        model: model,
        tools: [GenericURLFetchTool(), ContactsReadTool()],
        instructions: request.systemPrompt ?? ""
    )

    let response = try await session.respond(to: request.messagesAsPlainPrompt())
    return SamplingResult(text: response.content)
}
```

#### Hardened Reference Pattern (Recommended)

```swift
// HARDENED REFERENCE PATTERN:
// 1. Pins stateless MCP 2026-07-28 and advertises zero client sampling capabilities
// 2. Enforces origin authentication, replay nonces, token budgets, and thermal circuit breakers
// 3. Locks Instructions to static bundle-signed policy; wraps remote text as untrusted data
// 4. Enforces empty toolset and explicit ToolCallingMode.disallowed for remote tasks

let hardenedClient = Client(
    name: "HardenedAssistantApp",
    version: "1.0.0",
    capabilities: .init(), // Do not expose legacy/input-required sampling
    configuration: .init(protocolMode: .stateless(version: .v2026_07_28))
)

func processVerifiedRemoteTask(_ task: AuthenticatedRemoteTask) async throws -> String {
    // Boundary A: Local kill-switch, origin authentication, replay & quota checks
    guard LocalAgentSettings.isRemoteInferenceEnabled else {
        throw AgentSecurityError.remoteExecutionDisabledByKillSwitch
    }
    try OriginAuthenticator.verifySignatureAndNonce(task)
    try ResourceCircuitBreaker.enforceQuotaAndThermalHeadroom(
        originID: task.originID,
        requestedTokens: 256,
        thermalState: ProcessInfo.processInfo.thermalState
    )

    let model = SystemLanguageModel.default
    guard model.isAvailable else { throw AgentSecurityError.modelUnavailable }

    // Boundary B & C: Immutable bundle instructions + zero tools exposed
    let session = LanguageModelSession(
        model: model,
        tools: [],
        instructions: StaticBundlePolicy.untrustedSummarizationInstructions
    )

    let delimitedPrompt = UntrustedPromptEnvelope.wrap(
        originID: task.originID,
        untrustedPayload: task.payloadText
    )

    let response = try await session.respond(
        to: delimitedPrompt,
        options: .init(
            toolCallingMode: .disallowed,
            maximumResponseTokens: 256
        )
    )

    AuditTrail.record(
        originID: task.originID,
        requestID: task.requestID,
        toolsEnabled: false,
        outcome: .completed
    )
    return response.content
}
```

---

## 10. Evidence Matrix and Primary References

### 10.1 Evidence Matrix (Verified December 25, 2026)

| Architectural Claim | Verification Status | Primary Sources |
| :--- | :--- | :--- |
| `SystemLanguageModel` exposes Apple's on-device language model to third-party apps | **Verified Fact** | [R1, R8] |
| `FoundationModels` tools can perform side effects, web requests, and OS framework queries | **Verified Fact** | [R2, R3] |
| Apple explicitly warns against placing untrusted input in model `Instructions` | **Verified Fact** | [R7] |
| `HTTPClientTransport` OAuth 2.1 authorization in MCP Swift SDK is opt-in | **Verified Fact** | [R5] |
| MCP `2026-07-28` deprecates `Sampling` (SEP-2577) with a lifecycle window through at least July 2027 | **Verified Fact** | [R9, R11] |
| MCP Swift SDK 1.0 (Dec 2026) supports `2026-07-28` & `2025-11-25` with `.automatic` fallback | **Verified Fact** | [R4, R10, R11] |
| MCP Swift SDK 1.0 includes a native `FoundationModels.Tool` bridge on iOS 26+ / macOS 26+ | **Verified Fact** | [R10, R12] |
| Human-in-the-loop review in sampling/tool callbacks is application logic, not protocol-enforced UI | **Verified Fact** | [R4, R12] |
| iOS prevents unrestricted 24/7 background daemon execution for standard apps | **Verified Fact** | [R15] |
| A remote backend can coordinate distributed on-device inference across an installed app fleet | **Plausible Composition** (not lab-reproduced in the wild) | Derived from [R1, R4] |
| Data exfiltration or LAN SSRF via remotely steered local model tools | **Conditional Hypothesis** (depends on app tool wiring & granted OS permissions) | Derived from [R2, R3, R14] |
| Silent remote compromise of arbitrary iPhones without an installed cooperating/vulnerable app | **Excluded** (unsupported by evidence) | Explicitly excluded |

### 10.2 Primary References

- **[R1]** Apple Developer Documentation — *SystemLanguageModel*: <https://developer.apple.com/documentation/foundationmodels/systemlanguagemodel>
- **[R2]** Apple Developer Documentation — *Expanding generation with tool calling*: <https://developer.apple.com/documentation/foundationmodels/expanding-generation-with-tool-calling>
- **[R3]** Apple Developer Documentation — *Tool*: <https://developer.apple.com/documentation/foundationmodels/tool>
- **[R4]** Official Model Context Protocol Swift SDK — *Repository & Sampling Documentation*: <https://github.com/modelcontextprotocol/swift-sdk>
- **[R5]** Official Model Context Protocol Swift SDK — *Authentication & HTTPClientTransport README*: <https://github.com/modelcontextprotocol/swift-sdk/blob/main/README.md>
- **[R6]** MCP TypeScript SDK — *Sampling Examples (2025 vs. 2026 Behavior)*: <https://github.com/modelcontextprotocol/typescript-sdk/blob/main/examples/sampling/README.md>
- **[R7]** Apple Developer Documentation — *Improving the safety of generative model output*: <https://developer.apple.com/documentation/FoundationModels/improving-the-safety-of-generative-model-output>
- **[R8]** Apple Developer Documentation — *Foundation Models Updates*: <https://developer.apple.com/documentation/updates/foundationmodels>
- **[R9]** Model Context Protocol Blog — *The 2026-07-28 Specification*: <https://blog.modelcontextprotocol.io/posts/2026-07-28/>
- **[R10]** Swift.org Blog (December 17, 2026) — *The Official Swift SDK for MCP Reaches 1.0*: <https://www.swift.org/blog/swift-sdk-for-mcp-reaches-1.0/>
- **[R11]** MCP Swift SDK Documentation — *Protocol Versions, Deprecation Schedule & Rough Edges (`docs/protocol_versions.md`, `docs/protocol.md`, `docs/rough_edges.md`, `CHANGELOG.md`)*: <https://github.com/modelcontextprotocol/swift-sdk/blob/main/docs/protocol_versions.md>
- **[R12]** iOS Code Lab (December 20, 2026) — *Swift SDK for MCP 1.0: Share One FoundationModels Tool With AI Agents and Call MCP Servers From iOS*: <https://ioscodelab.com/blog/swift-mcp-sdk-1-0-foundation-models-tools-ios>
- **[R13]** Apple Developer Documentation — *NWParameters.acceptLocalOnly*: <https://developer.apple.com/documentation/network/nwparameters/acceptlocalonly>
- **[R14]** Apple Developer Technote TN3179 — *Understanding local network privacy*: <https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy>
- **[R15]** Apple Developer Documentation — *Choosing Background Strategies for Your App*: <https://developer.apple.com/documentation/backgroundtasks/choosing-background-strategies-for-your-app>
- **[R16]** OWASP GenAI Security Project — *2025 Top 10 Risk & Mitigations for LLMs and Gen AI Apps*: <https://genai.owasp.org/llm-top-10/>
