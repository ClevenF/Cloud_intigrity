# Browser research report — 2026-11-29

> Method note: pages were read live in Chrome on 2026-11-29 (IST), with WebSearch/WebFetch/Crossref used where a page was blocked. Anything not seen on a page is marked **NOT FOUND**. Quotations from the Li et al. preprint (CC BY 4.0) and Ahmed et al. 2026 (CC BY-NC-ND 4.0) are copied verbatim under those licences. Feng 2025 and Tian 2025 are paywalled, so their abstracts are **paraphrased**, not copied.

---

## 1. Close preprint (li2026chainhash)

J. Li, Y. Zhang, Y. Gu, "Chain-Hash Audit Framework with Trusted Anchoring for Tamper-Evident Evidence Lifecycle Management", Research Square preprint, v1, doi:10.21203/rs.3.rs-10394240/v1. Licence: CC BY 4.0. Affiliations: Columbia University (Li, Zhang), Johns Hopkins University (Gu).
Date discrepancy: the web page says "posted 20 Jul, 2026" but the PDF cover says "Posted Date: July 21st, 2026" — https://www.researchsquare.com/article/rs-10394240/v1

### 1.1 Abstract (verbatim)

"The rapid adoption of digital assets by institutional investors has created an urgent need for an audit framework that can provide reliable assurance in a complex transaction environment. Although hash functions are well established, they have not been widely used in the construction of coherent, auditable evidence chains for dynamic event-driven systems. A Chain-Hash Audit Framework (CHAF) is proposed. In contrast to normal hash-chain logging, which directly links raw log entries, CHAF inserts the authorization status, the time stamp, and the life cycle property prior to the recursive hash binding. In order to avoid relying solely on hash recursion, the framework adds signed checkpoints, write-once storage, and external timestamp anchoring, thus creating a tamper-evident and externally verifiable evidence chain. This architecture allows auditors to traverse the business history of a digital asset system in a continuous structure and semantics. The formal design of CHAF is given in this paper, including data structure, authentication protocol, embedded reconstruction mechanism, and role based access control. Through a prototype implementation configured around a digital asset management workload, the framework reduces audit trail reconstruction time by more than 70% compared to traditional log-based approaches, and provides cryptographic verification of tamper evidence."
— https://www.researchsquare.com/article/rs-10394240/v1

Keywords: Hash Chain; Audit Framework; Immutable Evidence; Digital Asset Compliance; Institutional Investment; Chain Hash; Cryptographic Audit Trail.

**Domain:** digital-asset / institutional-investment transaction auditing — *not* cloud file storage.

### 1.2 Method

All quotes from the full text (PDF, 12 pp.) at https://www.researchsquare.com/article/rs-10394240/v1

- **What is hashed.** Normalised "evidence objects", not raw log lines: "You parse transaction records, permissions changes, and system calls into uniform fields, including event type, event payload, role identifier, authorization scope, time stamp, and life cycle status." In the experiments each evidence object "includes the type of event, the payload digest, the role identifier, the permission scope, the time stamp, the life cycle status and the checkpoint index." Chain relation (Eq. 1): H_k = F(D_k ⊕ P_k ⊕ T_k ⊕ H_{k−1}), where F is "the selected SHA-256 hash function". Events are processed in "a batching window mechanism that partitions the event queue into groups of 64".
- **Keyed or plain chain.** Plain hash chain. No HMAC or per-record MAC is described. Integrity against a rewriting insider comes from **signed checkpoints** (the signature algorithm is **NOT FOUND**). Inconsistency inside the paper: Eq. 3 uses "the hash calculation operator based on the Keccak-256 extension function" and Eq. 5 uses "the mapping operator based on the BLAKE2 compression function", but §4.1 says "In the evaluated prototype, all cryptographic hash operations were implemented with SHA-256. Domain separation tags were used … The experimental implementation did not use Keccak-256 or BLAKE2 primitive."
- **What "trusted anchoring" is.** Signed checkpoints, write-once storage and an external timestamp: "Fixed size audit segments were generated during data ingestion, and each segment produced a signed checkpoint digest stored in a write-once audit directory. The corresponding timestamp digest was recorded via an external timestamping interface." The paper does **not** say which timestamp service it uses (RFC 3161 TSA, blockchain, OpenTimestamps, TPM or TEE) → **NOT FOUND**. **No blockchain or smart contract is used.** How often it anchors: once per "fixed length segment", and the segment length is **NOT FOUND**.
- **Per-version file receipts.** No. Receipts exist only for log/evidence nodes (each event carries a "payload digest"). There is no file-version receipt concept.
- **Truncation / deletion of newest records / rollback.** The threat model names deletion and reordering (see 1.3). Detection relies on checkpoint and timestamp mismatch: "If a later record is rewritten and recomputed locally, the modified segment's terminal hash will not match the signed checkpoint or time stamp digest." The paper does not explicitly discuss **tail truncation** (cutting records after the last checkpoint) or **rollback to an older consistent state** → **NOT FOUND**.
- **Full or incremental verification.** Bounded or windowed, not incremental with persistent verifier state: "The system uses sequential scanning, local hash recalculation, checkpoint verification, and bounded-window comparison" and it "limits the scope of each verification by a sliding window mechanism". For audit-path reconstruction, "the global audit chain is divided into fixed length segments and signed checkpoints, and a position mapping table is constructed to restrict the path search to a logarithmic range." There is **no** protected verifier state and **no** random sampling of old records.

### 1.3 Threat model

"CHAF defines verification in a bounded adversary model. An opponent can read, change, delete, insert, or re-order audit records, but it is not supposed to control isolated audit signature keys, write once storage policies, or external timestamping services."
Trusted: signature keys, WORM storage, external timestamping service. Attacker: a privileged administrator or external attacker with write access to the log ("a privileged administrator or an attacker rewrites a subsequent record and recalculates the affected hash values"). — https://www.researchsquare.com/article/rs-10394240/v1

### 1.4 Experiments and numbers

Source for everything below: https://www.researchsquare.com/article/rs-10394240/v1 (§4)

- **Hardware/software:** "Intel Xeon Gold 6330 processors and 128 GB of DDR4 memory", "Samsung PM9A3 NVMe solid state drive", "10 Gbps Ethernet", "Python 3.10 … on Ubuntu 22.04".
- **Dataset:** synthetic, "Based on DMIS operation logic"; three categories (transaction records, authorisation changes, system calls); "an event pool of 100,000 to 800,000 records".
- **Construction (Table 1, CHAF vs "traditional log structure"):**

| Events | Method | Rate (chains/s) | Write latency (ms) | Throughput (MB/s) | CPU % | Mem GB |
|---|---|---|---|---|---|---|
| 100k | Traditional | 168,420 | 0.41 | 81.6 | 34.8 | 3.2 |
| 100k | CHAF | 214,735 | 0.29 | 103.4 | 37.6 | 3.8 |
| 300k | Traditional | 161,285 | 0.47 | 78.9 | 39.5 | 4.6 |
| 300k | CHAF | 208,964 | 0.33 | 100.8 | 42.7 | 5.1 |
| 500k | Traditional | 154,973 | 0.53 | 75.1 | 44.2 | 5.9 |
| 500k | CHAF | 201,846 | 0.37 | 97.5 | 47.9 | 6.4 |
| 800k | Traditional | 147,562 | 0.61 | 71.8 | 49.6 | 7.4 |
| 800k | CHAF | 196,283 | 0.42 | 94.2 | 53.1 | 8.1 |

  Inconsistency: the text says "The CHAF throughput was maintained at 94 MB/s across all input scales", but the table shows 103.4 to 94.2 MB/s.
- **Attacks tested and detection:** "successive tampering across three nodes … detection precision of 99.4% with a response time of 96 ms"; five consecutive nodes: "98.9%, with an average response time of 113 ms"; "permission-field injection … 99.2%". Baseline: "91.2%, 87.6%, and 89.1% … all corresponding response times exceeded 140 ms." Deletion, reordering, truncation and rollback attacks were **not** evaluated separately (**NOT FOUND**). (Reviewer note: detection below 100% is unusual for deterministic hash-chain verification, and the paper does not explain it.)
- **Reconstruction time:** "0.84 s, 1.92 s, 3.08 s, and 4.67 s" (CHAF) vs "3.12 s, 6.85 s, 10.94 s, and 16.21 s" (baseline) at 100k–800k events, a "reduction … from 73.1% to 74.8%".
- **Stability:** "After 12 hours of continuous operation, chain integrity remained at 99.99%, and the node mismatch rate was only 0.006%."
- **Overhead:** per-event time "0.27 ms to 0.39 ms"; "one CHAF node took up an average of 128 bytes, which was about 18 percent higher than the conventional log".
- **Gas/cost numbers:** none (no blockchain) → **NOT FOUND**.

### 1.5 Compared against

Only an unnamed "traditional log structure" / "conventional log structure" baseline. There is **no** experimental comparison with any named prior system. The related-work references cited include AuditableLLM (Electronics 2025), Chen et al. JISA 2025 (Merkle multi-branch), Zhao et al. CCS 2025 ("Rethinking tamper-evident logging") and DASLog (IEEE IoT-J 2023). — https://www.researchsquare.com/article/rs-10394240/v1

### 1.6 Stated limitations

There is no limitations section. The only statement is in the Conclusions: "However, it is necessary to further optimize the system in a complex environment with multiple roles and dynamic changes. Future work could be focused on the following areas: Checkpoint Interval Optimization, Hierarchical Heterogeneous Storage Compression, Adaptive Validation, and Cross System Timestamp Validation." — https://www.researchsquare.com/article/rs-10394240/v1

### 1.7 Publication status

- Research Square page status: "Posted", "Version 1", "This is a preprint; it has not been peer reviewed by a journal." There is no "published version" link. — https://www.researchsquare.com/article/rs-10394240/v1
- Google Scholar cluster: 2 versions, both on researchsquare.com, with no journal version. It shows "Cited by 23". The citing items visible on page 1 come from callpress.org, onlinejandl.com, fupress.org, pagetree.org and sunpage.org, many on unrelated topics (education, agriculture, pipelines). This is a pattern worth noting before you treat the citation count as evidence of uptake. — https://scholar.google.com/scholar?cluster=3271625326456062296
- **Conclusion: not published in a peer-reviewed venue as of 2026-11-29.**

**How it differs from your design (summary):** CHAF has no per-file-version receipts, an unkeyed SHA-256 chain (no HMAC), an unspecified external timestamp (no smart contract or Ganache), bounded-window verification (no persistent verifier state and no random sampling of old records), and no explicit truncation or rollback experiments. It also does not target cloud storage. The overlap is the core idea of a hash chain plus signed checkpoints plus external anchoring.

Sources: https://doi.org/10.21203/rs.3.rs-10394240/v1 · https://www.researchsquare.com/article/rs-10394240/v1 · https://scholar.google.com/scholar?q=%22Chain-Hash+Audit+Framework%22 · https://scholar.google.com/scholar?cluster=3271625326456062296

---

## 2. New related work

Quartiles were not checked for most venues; "Q?" means not checked. JISA's 2025 SJR quartile (Q1) is from §4.

| # | Full reference + DOI | Venue / quartile | Summary | Overlap / difference with my design | URL |
|---|---|---|---|---|---|
| 1 | Q. Burke, A. Vahldiek-Oberwagner, M. Swift, P. McDaniel, "It's a Feature, Not a Bug: Secure and Auditable State Rollback for Confidential Cloud Applications" (REBOUND). DOI: **NOT FOUND** (arXiv:2511.13641) | Listed by co-author as IEEE S&P 2026 (top-tier; quartile n/a) | A reference monitor mediates all state transitions and keeps rollback protection while allowing policy-authorised rollbacks. Every rollback is recorded in a tamper-evident log and sealed into future state; historical state is authenticated via Merkle roots. | Closest on **rollback**: it treats legitimate versus malicious rollback explicitly with a tamper-evident log, but uses TEE or hardware roots rather than blockchain anchoring or HMAC receipts. | https://arxiv.org/abs/2511.13641 · https://vahldiek.github.io/publication/burke-2026 |
| 2 | D. Chu, A. Balasubramanian, D. Bao, N. Crooks, H. Howard, L. Katahanas, S. Ponnapalli, "Rollbaccine: Herd Immunity against Storage Rollback Attacks in TEEs", Proc. ACM Manag. Data 4(1), 2026. doi:10.1145/3786693 | SIGMOD 2026 (PACMMOD) | A device mapper that gives automatic disk-rollback resistance for unmodified applications in VM-based TEEs by replicating writes and restoring consistency; about 19% overhead on PostgreSQL, HDFS, ext4 and xfs. | Same threat (storage rollback) at block level, using replication and TEEs rather than hash receipts and external anchoring. Useful as a rollback-detection baseline to cite. | https://arxiv.org/abs/2505.04014v3 · https://researchr.org/publication/ChuBBCHKP26/bibtex |
| 3 | A. P. P. Hartono, A. Brito, C. Fetzer, "CRISP: Confidentiality, Rollback, and Integrity Storage Protection for Confidential Cloud-Native Computing", 2024 IEEE 17th Int. Conf. on Cloud Computing (CLOUD), pp. 141–152. doi:10.1109/CLOUD62652.2024.00026 | IEEE CLOUD 2024 (peer-reviewed; Scopus) | Embeds monotonic-counter values into SGX/SCONE file-system writes so that persisted state of cloud-native services cannot be rolled back after restarts. | Freshness and rollback for cloud storage via hardware counters. Your design gets freshness from signed checkpoints anchored on chain instead. | https://arxiv.org/abs/2408.06822 · https://fis.tu-dresden.de/portal/en/publications/crisp-confidentiality-rollback-and-integrity-storage-protection-for-confidential-cloudnative-computing(af6cfb45-c64b-41da-a933-90726fc15c5e).html |
| 4 | H. Chen, Z. Tao, Z. Wang, X. Liu, "Merkle multi-branch hash tree-based dynamic data integrity auditing for B5G network cloud storage", J. Inf. Secur. Appl. 89:103981, 2025. doi:10.1016/j.jisa.2025.103981 | JISA (Q1, SJR 2025) | A multi-branch Merkle structure for dynamic remote data-integrity auditing of cloud storage (also cited by Li et al. 2026). | Data-integrity auditing only (PDP-style). No operation log, checkpoints or rollback. Positions your work as covering log/metadata tampering on top of content integrity. | https://dblp1.uni-trier.de/rec/journals/istr/ChenTWL25.html · https://doi.org/10.1016/j.jisa.2025.103981 |
| 5 | Z. Liu, X. Zhang, G. Li, H. Cui, J. Wang, B. Xiao, "A Secure and Reliable Blockchain-based Audit Log System", ICC 2024 – IEEE Int. Conf. on Communications, pp. 2010–2015. doi:10.1109/ICC51166.2024.10623012 | IEEE ICC 2024 | A blockchain audit-log system designed against log-injection attacks and single points of failure, with a more general threat model than earlier blockchain log systems. | Same goal (tamper-proof audit logs anchored on chain). Check whether it handles truncation and rollback; it puts logs on chain rather than using periodic checkpoints. | https://unpaywall.org/10.1109%2FICC51166.2024.10623012 |
| 6 | J. D. Morillo Reina, T. J. Mateo Sanguino, "Decentralized and Secure Blockchain Solution for Tamper-Proof Logging Events", Future Internet 17(3):108, 2025. doi:10.3390/fi17030108 | MDPI Future Internet (Q?) | Certifies logging events on a public blockchain and compares transactions with and without metadata; finds Solana's response times suitable for moderately critical records. | Per-event on-chain certification versus your batched signed checkpoints. Useful for cost and latency comparison. | https://ariasmontano.uhu.es/bitstreams/b4afd29f-c493-450f-a256-9c0e07ab6346/download |
| 7 | K. Saito, "Proof of Authenticity of General IoT Information with Tamper-Evident Sensors and Blockchain", IEEE Region 10 Humanitarian Technology Conference (R10-HTC) 2025. IEEE DOI: **NOT FOUND** (arXiv:2512.18560) | IEEE R10-HTC 2025 (accepted per arXiv) | Devices sign readouts, link them with redundant hash chains, and submit Merkle-batched evidence to a blockchain service. | Very similar pattern (signing + hash chain + Merkle-batched blockchain anchoring) in IoT rather than cloud storage. There is no per-file-version receipt. | https://arxiv.org/abs/2512.18560 |
| 8 | W. Saena, C. Surawanitkun, M. Nokkaew, K. Sorn-In, N. Mueanrit, S. Kravenkit, "Blockchain-based Secure Log Management with LLM-assisted Querying System", ECTI Trans. EEC 24(3), Oct 2026. doi:10.37936/ecti-eec.2026243.262937 | ECTI-EEC (Q?) | Stores log hashes and metadata on chain as transactions and log files on IPFS for post-incident auditing, plus LLM querying. | Hash-on-chain log integrity. No HMAC chain, incremental verifier or rollback handling is mentioned. | https://ph02.tci-thaijo.org/index.php/ECTI-EEC/article/download/262937/174552/1051219 |
| 9 | S. R. Tadi, K. G. Rao, M. V. Gopalachari, C. C. Reddy, J. Bhimireddy, "Merkle-Tree-Based Verifiable Public Data Auditing for Cloud Object Storage Using Smart Contracts", arXiv:2610.36001 (Oct 2026) — **preprint** | arXiv (not peer-reviewed) | Hashes each object, builds a Merkle root, and stores only the root in an Ethereum contract (local Hardhat chain); an auditor checks objects with Merkle proofs. Detected all 15 single modifications, 2,205 modified objects and 830 deletions. | **Very close in setting** (S3-style storage plus a local Ethereum chain). It covers content integrity only, with no operation log, HMAC chain or rollback. You should cite and differentiate it. | https://arxiv.org/abs/2610.36001 |
| 10 | M. A. Yagiz, F. Horasan, A. H. Yurttakal, "Lightweight Tamper-Evident Log Integrity Verification for IoT Edge Environments: A Merkle Tree Pipeline with Adaptive Chunking", arXiv:2605.00065 (Apr 2026) — **preprint** | arXiv (not peer-reviewed) | A Merkle-tree pipeline over log entries with a trusted root as anchor (no blockchain); about 22 ms verification and O(log n) proofs; the paper says it analyses replay, truncation and injection. | Tamper-evident logs with a trusted anchor and selective verification. Contrast with your incremental verifier and random sampling. | https://arxiv.org/abs/2605.00065 · https://arxiv.org/html/2605.00065 |

Also seen but older or less relevant: BCALS (Trans. Emerging Telecom. Tech. 2022, doi:10.1002/ett.4272) — https://mural.maynoothuniversity.ie/id/eprint/20596/ ; LogStamping (arXiv:2505.17236, preprint) — https://arxiv.org/abs/2505.17236 ; Balatska et al., CEUR-WS Vol-4223 (blockchain-anchored compliance audit) — https://ceur-ws.org/Vol-4223/paper2.pdf .

---

## 3. Reference checks

### 3.1 Li, Tang, Kim, Xu — ContractChecker (SecureComm 2019)
- K. Li, Y. Tang, B. H. Kim, J. Xu, "Secure Consistency Verification for Untrusted Cloud Storage by Public Blockchains," in *Security and Privacy in Communication Networks (SecureComm 2019)*, **LNICST vol. 304**, Springer, Cham, **pp. 39–62**, first online 13 Dec 2019. **DOI: 10.1007/978-3-030-37228-6_3**. Print ISBN 978-3-030-37227-9; online ISBN 978-3-030-37228-6. — https://link.springer.com/chapter/10.1007/978-3-030-37228-6_3 (page shows "(LNICST,volume 304)" and "pp 39–62")
- dblp lists it as "SecureComm (1) 2019: 39-62" (i.e., Part I). — https://dblp1.uni-trier.de/rec/conf/securecomm/LiTKX19.html

### 3.2 Koisser & Sadeghi — Accountability of Things
- arXiv:2308.05557v1 (10 Aug 2023) only. The arXiv page has no journal-ref. — https://arxiv.org/abs/2308.05557
- dblp lists it only as "CoRR abs/2308.05557 (2023)". — https://dblp.org/search?q=Koisser+Sadeghi
- Google Scholar shows the arXiv version and a 2024 TU Darmstadt (tuprints) entry by D. Koisser (likely his dissertation; not verified). — https://scholar.google.com/scholar?q=%22Accountability+of+Things%22+tamper-evident+logging
- **Peer-reviewed venue: NOT FOUND.** Cite it as an arXiv preprint.

### 3.3 Feng et al. 2025 (Cluster Computing)
- S. Feng, L. Deng, Y. Gao, Y. Wu, J. Wen, "Blockchain-based remote data integrity auditing scheme with deduplication mechanism," *Cluster Computing* **28**, article **33** (2025). Received 05 Apr 2024; accepted 05 Oct 2024; published 22 Oct 2024. doi:10.1007/s10586-024-04800-0 — https://link.springer.com/article/10.1007/s10586-024-04800-0
- Abstract (**paraphrased**; the article is paywalled): existing remote data-integrity auditing schemes with deduplication rely on honest third-party auditors and have proof-of-ownership cost that grows linearly with the number of challenged blocks. The authors propose a blockchain-based scheme in which **smart contracts perform the integrity audit**, removing the TPA and "penalizing malicious cloud storage providers". They give security proofs in the random oracle model and compare performance against six RDIA-DE schemes.
- **Log tampering / rollback?** Not addressed. It is **data-integrity (block-level) auditing only**, with no operation log, metadata log or rollback model. Only the abstract was accessible (the page states "This is a preview of subscription content").

### 3.4 Tian et al. 2025 (FGCS 166:107709)
- H. Tian, N. Gan, F. Peng, H. Quan, C.-C. Chang, A. V. Vasilakos, "Smart contract-based public integrity auditing for cloud storage against malicious auditors," *Future Generation Computer Systems* **166**, 107709, May 2025. doi:10.1016/j.future.2025.107709 — https://api.crossref.org/works/10.1016/j.future.2025.107709
- Abstract (**paraphrased** from the Google Scholar snippet, because ScienceDirect showed a CAPTCHA): public auditing depends on TPAs, which may collude, procrastinate or forge results. The scheme uses certificateless authentication, a **blockchain-based challenge-generation algorithm** for fair random sampling, an **"auditing process preservation mechanism"** that records task completion times and metadata to prevent procrastination, and a post-auditing validation mechanism. — https://scholar.google.com/scholar?q=%22Smart+contract-based+public+integrity+auditing+for+cloud+storage+against+malicious+auditors%22
- **Log tampering / rollback?** It logs **auditor** activity on chain for accountability, but the protected asset is **data integrity**. Detection of tampering with the cloud's own operation logs, or of rollback of data or metadata, is **NOT FOUND** in the abstract. Full text not read.

### 3.5 Base paper — Ahmed, Zubair, Tawfik, Sci. Rep. 16:16697 (2026)
Published 16 April 2026; licence CC BY-NC-ND 4.0. — https://www.nature.com/articles/s41598-026-48705-x
- **What is stored on chain:** "The FileRegistry smart contract stores mappings from file identifiers to records containing the file owner's Ethereum address, cryptographic hash of encrypted file content, hash of metadata, registration timestamp, and status flag."
- **When:** once per file, after upload: "After successful encryption and storage, files are registered on the blockchain by computing h_C = SHA-256(C) for the encrypted content and h_M = SHA-256(M) for metadata, converting the file ID to bytes32 format via Keccak-256, constructing an Ethereum transaction calling the registerFile function, signing with the user's Ethereum private key, and broadcasting to the network". Also: "blockchain registration constitutes a one-time operation per file rather than a per-access overhead." Per-version registration or batching: **NOT FOUND** (one transaction per file).
- **Verification:** "Integrity verification compares the current file hash against the blockchain record. … If h'_C = h_C, return VERIFIED; otherwise return TAMPERED." and "The blockchain's immutability ensures registered hashes cannot be retroactively modified."
- **Chain/platform:** "The blockchain component utilized the Ganache local Ethereum development network, providing instant block mining for controlled performance evaluation." They also deployed on the Sepolia testnet ("executed 15 transactions") and propose Hyperledger Fabric for production.
- **Gas/cost numbers:** "registerFile() consumed 243,187 ± 18,432 gas units, grantAccess() required 87,521 ± 6,234 gas units, and verifyIntegrity() (view function) incurred zero gas cost"; "revokeAccess: 45,318"; contract deployment "gas consumption of 1,243,876 units"; mean registerFile time "287.5ms" on Ganache; Sepolia confirmation "averaged 15.3±4.7 seconds"; Sepolia "gas prices ranged from 0.1 to 1.8 Gwei". They give projected public-mainnet costs of "$5–50 per transaction during congestion".
- **Attacks it claims to detect / threat model:** "We adopt an honest-but-curious adversary model where cloud providers execute protocols correctly but attempt to learn information from stored data." The integrity claim is content modification: "Any modification to stored content produces a different hash with probability 1 − 2^{-256}, providing cryptographic proof of tampering." It mentions transaction-nonce replay protection ("The nonce prevents transaction replay attacks") and padding/truncation handling for ciphertext ("enables detection of truncation attacks"). The paper does **not** cover detection of operation-log tampering, log truncation, or rollback to an older file version (**NOT FOUND**). Exclusions: "We do not protect against side-channel attacks, quantum adversaries, or compromised client environments."
- Stated limitations: post-quantum vulnerability, metadata privacy (sizes, timestamps, access patterns observable), and a third item not read in full. — same URL.

---

## 4. Journals

SJR quartiles are the 2025 values shown on each scimagojr.com journal page. ScienceDirect "Journal Insights" pages show IF and CiteScore without a year label (read 2026-11-29).

| Journal | Quartile (year) | IF (year) | Free route? / APC USD | Time to decision | Length limit | Extended-conference policy | LaTeX / preprint | Fit | Source URLs |
|---|---|---|---|---|---|---|---|---|---|
| Computers & Security (Elsevier) | Q1 Computer Science (misc.); Q1 Law (SJR 2025) | 6.8 (year not labelled on page); CiteScore 15.4 | Yes, subscription route: "No publication fee charged to authors". OA APC **USD 3,310** | 2 days to first decision; 56 days to decision after review; 162 days to acceptance | "no longer than 12k words" incl. abstract, refs, appendices; abstract ≤250 words | **NOT FOUND** on guide | `.tex` accepted ("Double-column formatting is only permitted for LaTeX submissions"); preprints allowed ("Sharing preprints … will not count as prior publication") | Strong: core security venue, and tamper-evident audit logs fit squarely | https://www.sciencedirect.com/journal/computers-and-security/about/insights · https://www.sciencedirect.com/journal/computers-and-security/publish/guide-for-authors · https://www.scimagojr.com/journalsearch.php?q=28898&tip=sid |
| Future Generation Computer Systems (Elsevier) | Q1 Computer Networks & Comms; Q1 Hardware & Architecture; Q1 Software (2025) | 5.9 (not labelled); CiteScore 17.0 | Yes, subscription. OA APC **USD 3,270** | 3 d first decision; 72 d after review; 183 d to acceptance | "A manuscript longer than 18 pages will not be considered for review" | Allowed: "The paper should have 40% new contributions", plus a cover letter listing new sections, a comparison section, citation of the original, and a different title | `.tex` accepted; preprint per Elsevier policy (FGCS page not checked separately) | Good: cloud/distributed systems with security; you cite Tian 2025 from here | https://www.sciencedirect.com/journal/future-generation-computer-systems/about/insights · https://www.sciencedirect.com/journal/future-generation-computer-systems/publish/guide-for-authors · https://www.scimagojr.com/journalsearch.php?q=12264&tip=sid |
| Journal of Network and Computer Applications (Elsevier) | Q1 Computer Networks & Comms; Q1 CS Applications; Q1 Hardware & Architecture (2025) | 7.7 (not labelled); CiteScore 16.6 | Yes, subscription. OA APC **USD 3,080** | 11 d first decision; 88 d after review; 187 d to acceptance | **NOT FOUND** (only abstract ≤250 words) | **NOT FOUND** | `.tex` accepted ("We encourage you use our LaTeX template"); preprint **NOT FOUND** on page | Medium–good: networked/cloud systems; security is in scope | https://www.sciencedirect.com/journal/journal-of-network-and-computer-applications/about/insights · https://www.sciencedirect.com/journal/journal-of-network-and-computer-applications/publish/guide-for-authors · https://www.scimagojr.com/journalsearch.php?q=27277&tip=sid |
| IEEE Transactions on Cloud Computing | Q1 in Comp. Networks & Comms, CS Applications, Hardware & Arch., Information Systems, Software (2025) | Official value **NOT FOUND**. Third-party: 5.0 (2024, myhuiban) vs 5.97 (2025, scijournal) — unverified | Hybrid: "allowing either traditional manuscript submission or author-paid Open Access". TCC-specific APC **NOT FOUND** (IEEE general hybrid list) | **NOT FOUND** | Regular paper "12 double column pages (Submissions may be up to 18 pages in length, subject to MOPC" | Allowed if "the extended version contains substantial (at least 35%) additional technical material" and "any copyright commitments they have made outside the IEEE are not violated" | IEEEtran (IEEE CS); preprint **NOT FOUND** on page | Strong on topic (cloud security), most selective of the list | https://www.computer.org/csdl/journal/cc/write-for-us/15064 · https://www.computer.org/digital-library/journals/cc/cfp-ieee-transactions-cloud-computing · https://www.scimagojr.com/journalsearch.php?q=21100338351&tip=sid |
| IEEE Access | Q1 CS (misc.); Q1 Engineering (misc.); Q1 Materials Sci. (misc.) (2025) | **3.6 (2024 JCR)** official. Third-party sites claim 4.2 (2025 JCR), not confirmed on an IEEE page | No free route (fully OA). APC **USD 2,160** per submission-guidelines page; open.ieee.org page says **USD 2,075** (sources disagree) | "Submission to Publication 4 to 6 Weeks" (binary accept/reject) | No hard limit; "strongly recommend keeping the page count under 20 pages" | **NOT FOUND** on submission page | Word or LaTeX + PDF required; preprint **NOT FOUND** on page | Medium: fast and broad, but lower prestige for security | https://ieeeaccess.ieee.org/authors/submission-guidelines/ · https://ieeeaccess.ieee.org/about/ · https://open.ieee.org/for-authors/article-processing-charges/ · https://www.scimagojr.com/journalsearch.php?q=21100374601&tip=sid |
| Scientific Reports | Q1 Multidisciplinary (2025) | 4.9 (2025) per journal home page | No free route (fully OA). APC up to **USD 2,850** (DOAJ listing) | **NOT FOUND** (only "102 days" median for Guest-Edited Collections) | "no more than 11 typeset pages"; main text ≤4,500 words | **NOT FOUND** | LaTeX accepted ("we also accept LaTeX"); preprint policy **NOT FOUND** on page | Low–medium: the base paper is here, but there is no security-specific readership | https://www.nature.com/srep/ · https://www.nature.com/srep/author-instructions/submission-guidelines · https://doaj.org/toc/2045-2322 · https://www.scimagojr.com/journalsearch.php?q=21100200805&tip=sid |
| Cluster Computing (Springer) | Q1 Comp. Networks & Comms; Q1 Software (2025) | JIF **5.5 (2025)**; 5-yr 4.8 (2025) | Yes, hybrid (subscription route available). APC **NOT FOUND** | Median 25 days to first decision | **NOT FOUND** (abstract 100–150 words) | **NOT FOUND** (only "unless the new work concerns an expansion of previous work") | Springer Nature LaTeX template "[iicol]"; preprint **NOT FOUND** | Medium: you cite Feng 2025 from here; distributed-systems focus | https://link.springer.com/journal/10586 · https://link.springer.com/journal/10586/submission-guidelines · https://www.scimagojr.com/journalsearch.php?q=24596&tip=sid |
| Journal of Information Security and Applications (Elsevier) | Q1 Comp. Networks & Comms; Q1 Safety, Risk, Reliability & Quality; Q1 Software (2025) | 4.4 (not labelled); CiteScore 8.7 | Hybrid: OA APC **USD 2,670**; subscription option implied by guide ("subscription and open access articles") | 3 d first decision; 64 d after review; 162 d to acceptance | **NOT FOUND** | **NOT FOUND** | LaTeX/preprint not checked on JISA page (Elsevier standard) | Strong & realistic: applied security; Chen 2025 (Merkle auditing) is published here | https://www.sciencedirect.com/journal/journal-of-information-security-and-applications/about/insights · https://www.sciencedirect.com/journal/journal-of-information-security-and-applications/publish/open-access-options · https://www.scimagojr.com/journalsearch.php?q=21100332403&tip=sid |

---

## 5. Conferences

Only conferences whose deadline was confirmed on an official page are marked ✔. CONECCT 2027 is aggregator-only.

| Conference | Dates, place | Deadline | Pages / template | IEEE Xplore? | Fee (Indian student) | In person? | CFP URL |
|---|---|---|---|---|---|---|---|
| ✔ IEEE ICBC 2027 (9th IEEE Int. Conf. on Blockchain & Cryptocurrency, ComSoc) | 31 May – 4 Jun 2027, Toronto, Canada | **3 Dec 2026** (paper/poster); notification 19 Feb 2027 | Full "up to 8 pages", short "up to 4", SoK "up to 16"; IEEE conference template; double-blind with rebuttal | Yes: "Accepted and presented papers will appear in the conference proceedings and be submitted to IEEE Xplore." | **NOT FOUND** (registration "will open in the coming days") | Yes: "The paper must be presented by an author of that paper at the conference" (substitute presenter only via TPC Chair) | https://icbc2027.ieee-icbc.org/authors/call-papers · https://icbc2027.ieee-icbc.org/authors/submission-guidelines · https://icbc2027.ieee-icbc.org/registration-policies |
| ✔ IEEE COMPSAC 2027 (IEEE CS Signature Conf.; has Blockchain/Security symposia) | 13–16 Jul 2027, Tokyo, Japan | Full/short papers **31 Jan 2027**; workshop papers **15 Apr 2027** | "Short Papers: 6 pages"; "Workshop Papers: 6 pages"; full 10 pp; IEEE templates (Word/LaTeX/Overleaf) | OA option "in the conference proceedings on IEEE Xplore" (an explicit inclusion statement was not seen) | **NOT FOUND** | **NOT FOUND** for 2027 | https://ieeecompsac.computer.org/2027/ · https://ieeecompsac.computer.org/2027/information-for-authors/ |
| ✔ IEEE COEP CON 2027 (India) | 4–6 Jun 2027, COEP Tech University, Pune | **31 Mar 2027** (full paper) | **NOT FOUND** (links to IEEE templates) | **NOT FOUND** (only an empty "Indexed Proceedings" heading) | **NOT FOUND** | **NOT FOUND** | https://ieeecoepcon.coeptech.ac.in/ |
| ✔ IEEE ICPS 2027 (Industrial Cyber-Physical Systems, IES) | 10–14 May 2027, location **NOT FOUND** | **12 Jan 2027** | **NOT FOUND** for regular papers (WiP "up to 4 pages") | Yes: "submitted for inclusion in the IEEE Xplore online digital library" | **NOT FOUND** | **NOT FOUND** | https://icps2027.ieee-ies.org/for_authors/index.html |
| ⚠ IEEE CONECCT 2027 (IEEE Bangalore Section; India) | 13 Mar 2027 (aggregator), Bangalore | **15 Dec 2026** (aggregator only). Official 2027 site loaded blank | 2026 edition: "Research track (6–8 pages)"; 2026 had a "Cybersecurity and Blockchain Integrity" special track | 2026: proceedings; Xplore not confirmed | **NOT FOUND** | **NOT FOUND** | https://www.myhuiban.com/conference/4809.md · https://2026.connect.ieeebangalore.org/?p=37 · (official 2027: https://2027.connect.ieeebangalore.org/ — empty) |
| ✔ IEEE CCGrid 2027 (+ ICFEC 2027) | 24–27 May 2027, Dallas–Fort Worth, USA | **1 Dec 2026** (abstract 24 Nov 2026 — likely already passed) | **NOT FOUND** (CCGrid main track is usually 10 pp; not verified) | 2026 edition: "submitted for possible inclusion into IEEE Xplore" | **NOT FOUND** | **NOT FOUND** | https://easychair.org/cfp/ccgrid27 · https://hpcclab.org/ccgrid27/ |

**Checked, but not usable:** IEEE CSR 2027 has no 2027 CFP yet; the site still shows the 2026 edition (Lisbon, deadline 9 Mar 2026) — https://www.ieee-csr.org/ . IEEE NCC 2027 (IISc, 6 pages) closed on 16 Oct 2026 — https://ece.iisc.ac.in/~ncc2027/cfp.html . INDICON 2026 closed on 31 Aug 2026 and INDICON 2027 is not announced — https://ieeeindiacouncil.org/ieee-india-council-international-conference-indicon-2026/ . ICCCNT 2027 is "Dates: TBD" — https://www.showsbee.com/fairs/72449-ICCCNT-2027.html . I2CT 2027: **NOT FOUND**. IEEE CLOUD 2027: no 2027 CFP found (2026 deadline was Mar–Apr) — https://services.conferences.computer.org/2026/cloud/cloud-call-for-papers/ . "IEEE Cloud Summit 2027" on sessionize closes 28 Feb 2027, but the page does not say who organises it or whether there is a proceedings track — https://sessionize.com/ieee-cloud-summit-2027 .

---

## 6. Dual-publication policies

**IEEE ICBC 2027** — https://icbc2027.ieee-icbc.org/authors/submission-guidelines
- "Extended versions of selected papers will be invited to a special issue of a leading journal."
- No clause restricting later journal extension elsewhere was found. The copyright-transfer text is **NOT FOUND** on the site (it would be the standard IEEE eCF at camera-ready).

**IEEE COMPSAC 2027** — https://ieeecompsac.computer.org/2027/information-for-authors/
- "Authors can select the open access option and a Creative Commons BY license during the copyright process after their paper has been accepted." OA fee: "$640 for IEEE members; $800 for non-members".
- JC program: "Authors of papers published in a peer-reviewed journal (or accepted for publication) can present their plans for ongoing research based on the work described in that paper at this year's COMPSAC."
- No clause restricting later journal extension was found.

**IEEE COEP CON 2027 / CONECCT 2027** — no copyright or extension text on the official pages read → **NOT FOUND**.

**What governs the extension on the journal side (quoted):**
- IEEE TCC: "the extended version contains substantial (at least 35%) additional technical material; and (2) the authors have ensured that any copyright commitments they have made outside the IEEE are not violated by the eventual publication in TCC." — https://www.computer.org/digital-library/journals/cc/cfp-ieee-transactions-cloud-computing
- FGCS: "The paper should have 40% new contributions (that are not only extensions of related work)." and "The FGCS submission should have a different title from the original paper." — https://www.sciencedirect.com/journal/future-generation-computer-systems/publish/guide-for-authors
- IEEE copyright: the IEEE post-publication policy page says that for standard-copyright articles "Any third-party reuse requires permission from IEEE". An explicit IEEE statement about reusing your own conference paper in a non-IEEE journal was **NOT FOUND** on the pages read. — https://journals.ieeeauthorcenter.ieee.org/become-an-ieee-journal-author/publishing-ethics/guidelines-and-policies/post-publication-policies/ . Practical implication: if you choose CC BY open access at COMPSAC, reuse is unrestricted; otherwise cite the conference paper, rewrite rather than copy, and meet the journal's new-material threshold.

---

## 7. Could not access

- **ScienceDirect article page for Tian et al. (doi:10.1016/j.future.2025.107709):** a Cloudflare "Are you a robot?" CAPTCHA appeared, which I did not attempt to bypass. I used Crossref, Semantic Scholar (no abstract) and a Google Scholar snippet instead. ScienceDirect journal pages loaded later in the session.
- **Springer article full text for Feng et al.:** paywalled ("preview of subscription content"); abstract only.
- **scimagojr.com via WebFetch:** blocked. It loaded in Chrome after an automatic Cloudflare check.
- **computer.org TCC "write-for-us/15079":** 404. I used /15064 instead.
- **nature.com/srep/journal-information:** 404.
- **dblp search API:** robots-disallowed for the fetch tool. The dblp website was read in Chrome.
- **wikicfp.com:** robots.txt unreachable.
- **2027.connect.ieeebangalore.org (CONECCT 2027):** loaded with an empty page (no content).
- **IEEE Xplore pages:** not opened (DOIs taken from Crossref).
- **Scopus/JCR:** not accessed (subscription). IFs were taken from publisher pages only.
