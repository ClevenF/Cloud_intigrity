You are a research assistant with a web browser. Do the six tasks below on live web pages and return ONE markdown report in the exact format at the end. You have my permission to open any page, including publisher pages (Springer, Elsevier/ScienceDirect, IEEE Xplore, Research Square, Nature), Google Scholar, Scopus/SJR, and conference websites. If a page needs a login, a paywall or a CAPTCHA you cannot pass, say so and use the best open source instead (arXiv, author homepage, Semantic Scholar, Crossref). Never guess or fill in from memory: every fact needs a URL, and anything you could not confirm must be written as "NOT FOUND".

## Background (what my paper is about)

My paper describes a tamper-evident cloud storage framework:
- every file version gets a SHA-256 "hash receipt";
- every operation is written to an HMAC-keyed, hash-chained audit log;
- periodic signed checkpoints summarise the log head and can be anchored in an external store (an append-only smart contract on a local Ethereum chain, Ganache);
- an incremental verifier keeps a protected verifier state, so it checks only new records, plus a random sample of old ones;
- it detects content tampering, metadata edits, log record edits/deletion/reordering, log truncation and rollback.

The base paper I compare against is: H. M. A. Ahmed, S. Zubair, M. Tawfik, "A privacy-preserving cloud storage framework with hybrid encryption, homomorphic keyword search, and blockchain-based integrity verification", Scientific Reports 16:16697 (2026), doi:10.1038/s41598-026-48705-x.

## Task 1 (MOST IMPORTANT): read this preprint in full

J. Li, Y. Zhang, Y. Gu, "Chain-hash audit framework with trusted anchoring for tamper-evident evidence lifecycle management", Research Square preprint, posted 21 Jul 2026, doi:10.21203/rs.3.rs-10394240/v1 (https://doi.org/10.21203/rs.3.rs-10394240/v1). Open the full text (HTML or the PDF download).

Report:
1. The full abstract, copied word for word.
2. Its method, copied word for word where short, otherwise summarised precisely, covering:
   - what is hashed;
   - whether the chain is keyed (HMAC or signatures) or plain hashes;
   - what "trusted anchoring" is (blockchain? timestamp authority? TPM/TEE? which chain or service?) and how often it anchors;
   - whether it keeps per-version receipts for files or only log entries;
   - whether it handles truncation, deletion of the newest records, or rollback to an old state;
   - whether verification is full or incremental.
3. The threat model and trust assumptions (who is trusted, who is the attacker).
4. Experiments: the dataset/log sizes, the attacks tested, detection results, timing numbers, gas or cost numbers, and the hardware.
5. Which prior systems they compare against.
6. The limitations they state.
7. Whether it has since been published in a peer-reviewed venue. Check Google Scholar and the Research Square page for a "published version" link.

## Task 2: look for other very close recent work (2024–2026) that I may be missing

Search Google Scholar, IEEE Xplore, ScienceDirect, SpringerLink, arXiv and the IACR ePrint archive with queries such as:
- "tamper-evident audit log cloud storage blockchain anchoring"
- "hash chain audit log checkpoint smart contract cloud"
- "rollback attack detection cloud storage audit log"
- "incremental verification tamper-evident log"
- "per-version integrity receipts cloud storage"
- "forward-secure logging cloud blockchain anchor"

I already cite these, so skip them: Haber-Stornetta 1991, Schneier-Kelsey 1999, Bellare-Yee 1997, Crosby-Wallach 2009, Ma-Tsudik 2009, Certificate Transparency RFC 6962, SUNDR 2004, PDP (Ateniese 2007), PoR (Juels 2007), Erway 2009 (dynamic PDP), Wang 2010, Snodgrass 2004, Muniswamy-Reddy 2006, Pasquier 2017, Zawoad 2013, Liang 2017 ProvChain, Hasan 2009, Kim 1993, Feng 2025 (Cluster Computing), Tian 2025 (FGCS 107709), Li 2019 ContractChecker, Zhao 2025 (Nitro), Paccagnella 2020, Koisser 2023, Brandenburger 2017 (LCM and VICOS), AWS CloudTrail, S3 Object Lock.

List up to 10 NEW papers, most relevant first. For each give:
- full bibliographic data with the DOI;
- the venue and its quartile, if visible;
- a 2–3 sentence summary of what it does;
- one sentence on how it overlaps with or differs from my design above.
Prefer peer-reviewed journals and conferences over preprints.

## Task 3: finish checking these references

- K. Li, Y. Tang, B. H. Kim, J. Xu, "Secure consistency verification for untrusted cloud storage by public blockchains" (arXiv:1904.06626). Find the SecureComm 2019 proceedings version: the LNICST volume, the pages and the DOI.
- D. Koisser, A.-R. Sadeghi, "Accountability of Things: Large-scale tamper-evident logging for smart devices" (arXiv:2308.05557). Has it been published at a venue? If so, give the full data and the DOI.
- Feng et al., Cluster Computing 28(1):33, 2025, doi:10.1007/s10586-024-04800-0. Give the abstract, and say whether it detects log tampering or rollback, or only data integrity.
- Tian et al., Future Generation Computer Systems 166:107709, 2025, doi:10.1016/j.future.2025.107709. Same as for Feng: the abstract, plus whether it detects log tampering or rollback, or only data integrity.
- The base paper (Ahmed et al. 2026, above). Describe exactly how its blockchain integrity verification works:
  - what is stored on chain, and when (per upload? per version? batched?);
  - which chain or platform;
  - any gas or cost numbers;
  - which attacks it claims to detect.
  Copy the key sentences word for word.

## Task 4: choose the journal for the extended version

For each of these journals:
- Computers & Security (Elsevier)
- Future Generation Computer Systems (Elsevier)
- Journal of Network and Computer Applications (Elsevier)
- IEEE Transactions on Cloud Computing
- IEEE Access
- Scientific Reports
- Cluster Computing (Springer)
- Journal of Information Security and Applications (Elsevier)

Give the following, using the journal's official "Guide for Authors" page and SJR (scimagojr.com) or JCR, with the year of each figure:
1. The SJR quartile in Computer Science / Computer Networks / Security (or Information Systems), and the latest impact factor.
2. Whether publishing is free (the subscription route) or an open-access APC is mandatory, and the APC amount in USD.
3. The typical time to first decision and to acceptance, if the journal publishes them.
4. The article length or word/page limits for a research article.
5. Its policy on submitting an extended version of a conference paper: whether it is allowed, and how much new material it requires.
6. Whether it accepts LaTeX (elsarticle or IEEEtran) and allows arXiv preprints.
7. A one-line fit judgement for my topic: cloud storage integrity, tamper-evident audit logs, blockchain anchoring.

## Task 5: find conference venues for the 6-page IEEE version

Find 6–10 conferences that meet all of these:
- published by IEEE (in IEEE Xplore, Scopus-indexed);
- accept a 6-page IEEE two-column paper;
- cover cloud security, blockchain, data integrity or cybersecurity;
- have a paper submission deadline between now and April 2027 (check the call-for-papers page, not aggregator sites alone).

Include some held in India (for example IEEE section conferences: INDICON, CONECCT, ICCCNT, I2CT, etc.) and some international ones. For each give:
- the name and edition;
- the dates and location;
- the submission deadline;
- the page limit and template;
- whether the proceedings go to IEEE Xplore;
- the registration fee for an Indian student author, if stated;
- whether in-person presentation is mandatory;
- the CFP URL.

## Task 6: dual-publication rules

For the 3 best-fitting conferences from Task 5, find any statement about later journal extension or copyright transfer that would stop me publishing an extended version in a journal. Copy the exact policy text and give the URL.

## Output format (follow exactly)

```
# Browser research report — <date>

## 1. Close preprint (li2026chainhash)
### 1.1 Abstract (verbatim)
### 1.2 Method
### 1.3 Threat model
### 1.4 Experiments and numbers
### 1.5 Compared against
### 1.6 Stated limitations
### 1.7 Publication status
Sources: <URLs>

## 2. New related work
| # | Full reference + DOI | Venue / quartile | Summary | Overlap / difference with my design | URL |

## 3. Reference checks
(one subsection per item, with URLs; quotes in quotation marks)

## 4. Journals
| Journal | Quartile (year) | IF (year) | Free route? / APC USD | Time to decision | Length limit | Extended-conference policy | LaTeX / preprint | Fit | Source URLs |

## 5. Conferences
| Conference | Dates, place | Deadline | Pages / template | IEEE Xplore? | Fee (Indian student) | In person? | CFP URL |

## 6. Dual-publication policies
(exact quoted text + URL per conference)

## 7. Could not access
(list every page you could not open and why)
```

Rules:
- Copy quotations exactly.
- Put a URL next to every fact.
- Write "NOT FOUND" instead of guessing.
- Do not invent DOIs, deadlines or fees.
- If two sources disagree, report both.
