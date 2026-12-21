# Research notes (2026-12-21)

Condensed findings that drive [../PLAN.md](../PLAN.md). Items marked (unverified) come from background knowledge and need a primary-source check before they become commitments.

## Platform APIs

- Windows Endpoint Security Platform (WESP), GA on Windows 11, user-mode filter/notify/block for file, process, registry, Object Manager. Vendor adoption Q4 2026 to H1 2027. Network not in initial scope. https://techcommunity.microsoft.com/blog/windows-itpro-blog/whats-next-windows-endpoint-security-platform/4572663
- Windows Resiliency Initiative background: https://blogs.windows.com/windowsexperience/2025/06/26/the-windows-resiliency-initiative-building-resilience-for-a-future-ready-enterprise
- Threat-Intelligence ETW needs an AM-PPL consumer, which needs an ELAM driver (unverified detail).
- Apple ES entitlement: request through Apple; approval takes 2 to 13 months; ask for Developer ID distribution, not only development. https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.endpoint-security.client , https://developer.apple.com/forums/thread/860837 , https://developer.apple.com/forums/thread/714768
- BPF LSM requires CONFIG_BPF_LSM, BTF, and `bpf` in the active LSM list (often needs a boot flag). ARM64 gaps before 6.3. https://aquasecurity.github.io/tracee/dev/docs/install/lsm-support , https://docs.rs/crate/aya/latest/source/src/programs/lsm.rs
- MDE dropped auditd, uses eBPF on Linux; known kernel-specific eBPF hangs. https://learn.microsoft.com/en-us/defender-endpoint/linux-support-ebpf
- CrowdStrike Linux sensor prefers user mode (eBPF) from 7.30; blocked specific kernels after a verifier bug. https://www.uptycs.com/linux-edr-best-practices-guide-uptycs

## Products

- Wazuh 5.0.0 (Dec 2026), manager writes directly to the indexer (OpenSearch 3). https://documentation.wazuh.com/current/release-notes/release-5-0-0.html
- Elastic Defend: 2025 driver non-paged memory advisory; 800+ YARA BYOVD rules. https://www.elastic.co/security-labs/blog/vulnerable-driver-detection-elastic-defend-byovd , https://www.helpnetsecurity.com/2026/08/03/elastic-defend-vulnerable-driver-detection/
- Sysmon for Linux (eBPF, MIT/GPL-2). https://github.com/Sysinternals/SysmonForLinux
- Falco vs Tetragon 2026 comparison. https://safeguard.sh/resources/blog/tetragon-vs-falco-runtime-security-2026
- Velociraptor CPU throttling. https://rapid7.com/blog/post/2022/04/25/velociraptor-version-0-6-4-dead-disk-forensics-and-better-path-handling-let-you-dig-deeper-2
- Charlotte AI AgentWorks: https://www.crowdstrike.com/en-us/blog/how-charlotte-ai-agentworks-fuels-securitys-agentic-ecosystem/ ; Defender Security Copilot agents: https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/ignite-2025-whats-new-in-microsoft-defender/4469996

## Detection, data, AI

- Sigma spec v2.1.0 (2025-08), correlation rules. https://graylog.org/post/sigma-specification-2-0-what-you-need-to-know ; Rust correlation engine candidate rsigma-eval (young; vet). https://docs.rs/crate/rsigma-eval/0.15.0/source/README.md
- YARA-X 1.0 stable (2025-06), classic YARA in maintenance. https://blog.virustotal.com/2025/06/yara-x-100-stable-release-and-its.html
- Elastic detection-rules are ELv2: read for ideas, do not redistribute. https://github.com/elastic/detection-rules
- OCSF for Security Lake. https://docs.aws.amazon.com/security-lake/latest/userguide/open-cybersecurity-schema-framework.html
- Google SecOps ingestion limits (4 MB/log, ~2 MB batch). https://docs.cloud.google.com/chronicle/docs/reference/ingestion-api
- Sentinel Logs Ingestion (DCR). https://learn.microsoft.com/azure/sentinel/connect-logstash-data-connection-rules
- go-tuf v2. https://github.com/flynn/go-tuf ; Sigstore with own TUF root. https://blog.sigstore.dev/sigstore-bring-your-own-stuf-with-tuf-40febfd2badd/
- OWASP LLM01:2026 prompt injection. https://genai.owasp.org/llm2026/llm012026-prompt-injection/
- EMBER2024 dataset and LightGBM models. https://arxiv.org/abs/2506.05074 , https://huggingface.co/joyce8/EMBER2024-benchmark-models
- Chrome native messaging. https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging ; force-installed MV3 extensions keep blocking webRequest. https://groups.google.com/a/chromium.org/g/chromium-extensions/c/tT--2exZsqA ; Firefox policies. https://firefox-admin-docs.mozilla.org/reference/policies/
- Browser security market: https://cloud.google.com/blog/products/chrome-enterprise/the-future-of-browser-based-security-leveraging-browser-data-for-proactive-defense , https://pushsecurity.com/blog/the-top-10-browser-security-solutions-in-2026
