# Literature search for the journal version (J6)

Working list of candidate references found on 2026-11-29 through web searches. **None of
these is verified yet**: details come from search snippets and listing pages. Before
citing, open each publisher/DOI page, confirm authors, title, venue, year and pages, read
at least the abstract and the relevant section, then move it to `references.md`.

Conference-paper references [1]–[20] are already verified (`references.md`).

## Search log

| Date | Query (web search) | Purpose |
|---|---|---|
| 2026-11-29 | blockchain-based cloud data integrity auditing scheme 2024 2025 journal | recent blockchain auditing schemes (closest to the base paper) |
| 2026-11-29 | tamper-evident audit log hash chain forward integrity 2023 2024 2025 | recent secure-logging work |
| 2026-11-29 | rollback attack detection cloud storage versioning integrity verification fork consistency | rollback/fork consistency (our checkpoint and rollback results) |
| 2026-11-29 | secure logging forward security tamper-evident log 2024 IEEE Transactions OR ACM CCS OR NDSS | top-venue secure logging |

Still to search: Google Scholar / IEEE Xplore / ACM DL / Scopus with a fixed string, e.g.
`("cloud storage" OR "outsourced data") AND (integrity OR "tamper-evident") AND (audit log OR provenance OR blockchain)`, 2021–2026, then screen titles → abstracts → full text and record counts (PRISMA-style) for the related-work section.

## Candidates by theme

### A. Blockchain-based integrity auditing of cloud data (positions the base paper and BA)

| Candidate | Venue (unverified) | Link | Why relevant |
|---|---|---|---|
| Feng, Deng, Gao et al., "Blockchain-based remote data integrity auditing scheme with deduplication mechanism" | Cluster Computing 28, art. 33 (2025) | https://link.springer.com/article/10.1007/s10586-024-04800-0 | Smart contracts replace the third-party auditor; per-file anchoring like the base paper |
| "Smart contract-based public integrity auditing for cloud storage against malicious auditors" | Future Generation Computer Systems (2025), doi 10.1016/j.future.2025.107709 | https://www.sciencedirect.com/science/article/abs/pii/S0167739X25000044 | Blockchain-generated challenges; dishonest auditors |
| "A Blockchain-Based Multi-Cloud Storage Data Auditing Scheme to Locate Faults" | venue unclear (2024); check before use | https://www.semanticscholar.org/paper/57c181d2af887abf0bd1bf694f55fd86ca4f6a0c | Multi-cloud; probably low-tier, use only if verified |
| Tang et al.?, "Secure Consistency Verification for Untrusted Cloud Storage by Public Blockchains" | arXiv 1904.06626 (published at SecureComm 2019?) | https://arxiv.org/abs/1904.06626 | Commits an operation log to a public blockchain; "forking-by-races"; closest to anchoring checkpoints on chain |

### B. Tamper-evident and secure logging

| Candidate | Venue (unverified) | Link | Why relevant |
|---|---|---|---|
| "Rethinking Tamper-Evident Logging: A High-Performance, Co-Designed Auditing System" (Nitro) | ACM CCS 2025, doi 10.1145/3719027.3765024 | https://arxiv.org/abs/2509.03821 | Recent top-venue logging; forward security; performance under load |
| Paccagnella et al., "Custos: Practical tamper-evident auditing of operating systems using trusted execution" | NDSS 2020 | https://par.nsf.gov/servlets/purl/10146530 | TEE-based tamper-evident auditing |
| "Accountability of Things: Large-Scale Tamper-Evident Logging for Smart Devices" | arXiv 2308.05557 (2023; venue?) | https://arxiv.org/abs/2308.05557 | Forward-integrity chains at scale with a notary (cf. our external checkpoint store) |
| Crosby & Wallach (2009), Bellare & Yee (1997), Schneier & Kelsey (1999), Ma & Tsudik (2009) | — | already cited [6]–[9] | foundations |

### C. Rollback and fork consistency

| Candidate | Venue (unverified) | Link | Why relevant |
|---|---|---|---|
| Li, Krohn, Mazières, Shasha, "Secure untrusted data repository (SUNDR)" | OSDI 2004 | — | Origin of fork consistency for untrusted storage |
| Brandenburger, Cachin, Lorenz, Kapitza, "Rollback and forking detection for trusted execution environments using lightweight collective memory" (LCM) | DSN 2017 | https://arxiv.org/abs/1701.00981 | Rollback detection with small client state (cf. our verifier state, P6) |
| Brandenburger, Cachin, Knežević, "Don't trust the cloud, verify: integrity and consistency for cloud object stores" (VICOS) | ACM TOPS 2017? | — | Fork-linearizable verification for cloud object storage |
| "A Last-Level Defense for Application Integrity and Confidentiality" | arXiv 2311.06154 (2023) | https://arxiv.org/abs/2311.06154 | TEEs alone do not stop rollback/fork |

## How each theme is used in the journal paper

* A → Related work and the comparison section: per-file/per-version anchoring (base paper, BA)
  versus history anchoring (our checkpoints); cost comparison with S3's gas measurements.
* B → Related work on logging; Nitro and Custos are the performance and TEE reference
  points; our contribution is binding file metadata into the log and the graded evaluation.
* C → Discussion of rollback (P4, P6): our checkpoints and verifier state are a
  single-verifier form of the rollback protection studied there; multi-client fork
  consistency is out of scope and named as such.
