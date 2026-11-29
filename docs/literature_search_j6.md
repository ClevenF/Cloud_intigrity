# Literature search for the journal version (J6)

Working list of candidate references found on 2026-11-29 through web searches. **Verification status is in the section of that name below;** the theme tables below are the original unverified notes: details come from search snippets and listing pages. Before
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

## Verification status (2026-11-29)

Bibliographic data checked against Crossref records (api.crossref.org) or the arXiv
abstract page; Springer, ScienceDirect and DBLP refuse automated access, so for the two
journal articles only the metadata (not the text) is confirmed. **Still read each paper
before citing it for a specific claim.**

| Key | Reference (as verified) | Source checked | Status |
|---|---|---|---|
| feng2025 | S. Feng, L. Deng, Y. Gao, Y. Wu, J. Wen, "Blockchain-based remote data integrity auditing scheme with deduplication mechanism," *Cluster Computing*, vol. 28, no. 1, art. 33, 2025 (online 22 Oct 2024), doi:10.1007/s10586-024-04800-0 | Crossref | metadata verified; text not read |
| tian2025 | H. Tian, N. Gan, F. Peng, H. Quan, C.-C. Chang, A. V. Vasilakos, "Smart contract-based public integrity auditing for cloud storage against malicious auditors," *Future Generation Computer Systems*, vol. 166, art. 107709, May 2025, doi:10.1016/j.future.2025.107709 | Crossref | metadata verified; text not read |
| li2019contract | K. Li, Y. Tang, B. H. Kim, J. Xu, "Secure consistency verification for untrusted cloud storage by public blockchains" (ContractChecker), SecureComm 2019; arXiv:1904.06626 | arXiv (comment "SecureComm 19") | verified on arXiv; confirm the SecureComm proceedings DOI/pages (Springer LNICST) |
| zhao2025nitro | R. Zhao, M. Shoaib, V. T. Hoang, W. U. Hassan, "Rethinking tamper-evident logging: A high-performance, co-designed auditing system," in *Proc. ACM CCS 2025*, doi:10.1145/3719027.3765024 (arXiv:2509.03821) | arXiv (journal-ref + DOI) | verified; pages to add from ACM DL |
| paccagnella2020 | R. Paccagnella, P. Datta, W. U. Hassan, A. Bates, C. W. Fletcher, A. Miller, D. Tian, "Custos: Practical tamper-evident auditing of operating systems using trusted execution," in *Proc. NDSS 2020*, doi:10.14722/ndss.2020.24065 | Crossref | verified |
| koisser2023 | D. Koisser, A.-R. Sadeghi, "Accountability of Things: Large-scale tamper-evident logging for smart devices," arXiv:2308.05557, 2023 | arXiv | verified as preprint; no venue listed — cite as preprint or find the published version |
| brandenburger2017lcm | M. Brandenburger, C. Cachin, M. Lorenz, R. Kapitza, "Rollback and forking detection for trusted execution environments using lightweight collective memory," in *Proc. DSN 2017* (arXiv:1701.00981) | arXiv (comment) | verified; add IEEE DOI/pages |
| brandenburger2017vicos | M. Brandenburger, C. Cachin, N. Knežević, "Don't trust the cloud, verify: Integrity and consistency for cloud object stores," *ACM Trans. Privacy and Security*, vol. 20, no. 3, pp. 1–30, 2017, doi:10.1145/3079762 (conference version: SYSTOR 2015, doi:10.1145/2757667.2757681) | Crossref | verified |
| fernandez2023lld | G. P. Fernandez, A. Brito, A. P. P. Hartono, M. U. Sardar, C. Fetzer, "A last-level defense for application integrity and confidentiality," arXiv:2311.06154, 2023 | arXiv | verified as preprint; low priority |
| li2004sundr | J. Li, M. Krohn, D. Mazières, D. Shasha, "Secure untrusted data repository (SUNDR)," in *Proc. 6th USENIX OSDI*, San Francisco, CA, Dec. 2004 | usenix.org | verified (no page numbers on the page) |
| li2026chainhash | J. Li, Y. Zhang, Y. Gu, "Chain-hash audit framework with trusted anchoring for tamper-evident evidence lifecycle management," Research Square preprint, posted 21 Jul 2026, doi:10.21203/rs.3.rs-10394240/v1 | Crossref | **new, very close to this work** (hash chain + trusted anchoring); read it and position against it as concurrent, non-peer-reviewed work |
| — | "A Blockchain-Based Multi-Cloud Storage Data Auditing Scheme to Locate Faults" | — | dropped (venue unclear) |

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
