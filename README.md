# Remote-Steered On-Device LLM Inference & Agentic Tool Execution on Apple Platforms

[![Document Type](https://img.shields.io/badge/Document-Architecture%20Whitepaper%20%26%20Hardening%20Advisory-0A66C2)](#)
[![Target Platforms](https://img.shields.io/badge/Platforms-iOS%2026%2F27%20%7C%20iPadOS%2026%2F27%20%7C%20macOS%2026-111111)](#)
[![Protocol Case Study](https://img.shields.io/badge/MCP%20Swift%20SDK-v1.0%20(2026--07--28%20%26%202025--11--25)-4B32C3)](#)
[![License: CC BY 4.0 / MIT](https://img.shields.io/badge/License-CC%20BY%204.0%20%2F%20MIT-2EA043)](./LICENSE)

**Vendor-neutral technical architecture whitepaper and hardening advisory analyzing trust boundaries, composition risks, and defensive controls when pairing Apple's on-device `FoundationModels` (`SystemLanguageModel`) with remote orchestrators or Model Context Protocol (MCP) integrations.**

- **Author:** Thomas Fellner — Independent Security Researcher (Austria) · `home@thomas-fellner.com`
- **Release Date:** December 25, 2026 (`v1.0.0`, revised from initial September 26, 2026 research)
- **Primary Document:** [`AFM_MCP_Architecture_Hardening_Advisory_EN.md`](./AFM_MCP_Architecture_Hardening_Advisory_EN.md)

---

## Overview

Most mobile AI security assessments assume inference happens in the cloud. On-device models invert that topology: when a third-party iOS or macOS application exposes Apple's local `SystemLanguageModel` and developer-defined `Tool` implementations to tasks originating from an external backend or an MCP server, **the mobile application itself becomes the decisive policy enforcement point**.

This publication does **not** claim an iOS zero-day, sandbox escape, or OS permission bypass. Instead, it documents a realistic composition risk across four distinct trust boundaries and provides a concrete engineering baseline to harden agent-enabled Apple applications.

### The Four Critical Trust Boundaries

| Boundary | Transition | Core Architectural Risk | Key Defensive Control |
| :--- | :--- | :--- | :--- |
| **Boundary A** | Remote Server -> App | Unauthenticated task injection, replay, or `.automatic` protocol fallback from MCP `2026-07-28` to legacy `2025-11-25` sampling | Authenticated TLS, per-device credentials, and explicit `.stateless(version: .v2026_07_28)` pinning |
| **Boundary B** | App -> Local Model | Mapping server-controlled `systemPrompt` or untrusted payloads into high-priority `FoundationModels` `Instructions` | Static bundle-signed `Instructions`; wrap remote payloads strictly as untrusted prompt data |
| **Boundary C** | Local Model -> Tools | Default `ToolCallingMode.allowed`, unvalidated tool arguments, and advisory-only human-in-the-loop guidance | Default `ToolCallingMode.disallowed` for remote tasks, strict Swift schema validation, and local user-presence checks |
| **Boundary D** | Tools -> OS / Network | Data exfiltration via pre-authorized read tools (e.g., Contacts/HealthKit) or LAN/internal SSRF via generic URL fetchers | Read/write tool separation, RFC1918/loopback/link-local egress blocklists, and hard token/thermal quotas |

---

## Repository Contents

| File | Purpose |
| :--- | :--- |
| [`AFM_MCP_Architecture_Hardening_Advisory_EN.md`](./AFM_MCP_Architecture_Hardening_Advisory_EN.md) | Complete technical whitepaper: ecosystem analysis (Apple `FoundationModels` & MCP Swift SDK 1.0), threat model, Findings `F-01`–`F-09`, OWASP GenAI / CWE mappings, 12-point hardening checklist, 4-stage lab validation plan, and Swift anti-pattern vs. hardened reference code. |
| [`CITATION.cff`](./CITATION.cff) | Machine-readable Citation File Format (`1.2.0`) metadata enabling native GitHub APA/BibTeX citation export. |
| [`LICENSE`](./LICENSE) | Dual-license terms: **CC BY 4.0** for advisory prose, tables, and checklists; **MIT License** for Swift reference code snippets. |

---

## Citation

If you reference this threat model, boundary taxonomy, or hardening checklist in security reviews, academic work, or engineering guidelines, please cite:

```bibtex
@techreport{fellner2026afmmcp,
  author      = {Fellner, Thomas},
  title       = {Remote-Steered On-Device LLM Inference and Agentic Tool Execution on Apple Platforms: Trust Boundaries, Composition Risks, and Hardening Controls},
  institution = {Independent Security Research},
  year        = {2026},
  month       = dec,
  version     = {1.0.0},
  address     = {Austria},
  note        = {Architecture Whitepaper and Hardening Advisory}
}
```

## License

- **Advisory Text, Tables & Checklists:** Licensed under [Creative Commons Attribution 4.0 International (CC BY 4.0)](./LICENSE).
- **Reference Code Examples:** Licensed under the [MIT License](./LICENSE) for frictionless integration into production iOS and macOS codebases.
