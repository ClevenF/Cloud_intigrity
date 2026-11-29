# Base paper analysis

**Paper:** H. M. A. Ahmed, S. Zubair, and M. Tawfik, "A privacy-preserving
cloud storage framework with hybrid encryption, homomorphic keyword search,
and blockchain-based integrity verification," *Scientific Reports*, vol. 16,
art. 16697, 2026, doi:10.1038/s41598-026-48705-x. Received 25 Feb 2026,
accepted 9 Apr 2026. Open access (CC BY-NC-ND 4.0).

> **Source.** Read in full from the published PDF in
> [`references/`](../references/). Page numbers below refer to that PDF.
> The algorithm boxes (Algorithms 1–7) and the Solidity listings are images in
> the PDF. Their content is described from the surrounding text only.

The earlier draft of this project used Imran et al. (2017) as its base paper.
That analysis is kept in [imran_2017_analysis.md](imran_2017_analysis.md),
and Imran et al. is cited in the paper as related work.

## 1. What the paper does

| Aspect | What the paper describes |
|---|---|
| Goal | Confidentiality, searchability and integrity for outsourced cloud storage (p. 1) |
| Architecture | Five layers: client, cryptographic, distributed storage (5 nodes, `SHA-256(fid‖i) mod 5`), blockchain, MySQL metadata (p. 7) |
| Confidentiality | AES-256-CBC with HMAC-SHA-256 (encrypt-then-MAC, same key for both, HKDF planned), ECIES on brainpoolP256r1 for the AES key, Paillier (2048-bit) for keyword hashes (pp. 8–10) |
| Authenticity | ECDSA (secp256k1) over SHA-256 of the plaintext file (p. 9) |
| **Integrity mechanism** | `FileRegistry` smart contract stores `(owner, h_C, h_M, t, status)` with `h_C = SHA-256(ciphertext)` and `h_M = SHA-256(metadata)`. `verifyIntegrity` recomputes `h_C` and compares: VERIFIED / TAMPERED / NOT_FOUND (pp. 12–15) |
| Contract functions | `registerFile`, `verifyIntegrity` (view, gas-free), `grantAccess`, `revokeAccess` (p. 14). No update or new-version function is described. |
| Registration frequency | "blockchain registration constitutes a one-time operation per file rather than a per-access overhead" (p. 17) |
| Audit trail | On-chain events `FileRegistered`, `AccessGranted`, `AccessRevoked` (Fig. 13, p. 24) |
| Threat model | Honest-but-curious provider that "execute[s] protocols correctly" but tries to learn data. Blockchain assumed BFT with honest majority. Side channels, quantum and compromised clients excluded (p. 7) |
| Testbed | Six Intel i5 3.6 GHz / 16 GB / Windows 11 PCs. Ganache single-node Ethereum (instant mining); 15 transactions on Sepolia; 300-node simulated overlay for TPA selection (p. 16) |
| Implementation | Python 3.8+, about 2,000 lines; pycryptodome, tinyec, python-phe, ecdsa, web3.py, MySQL. Code on GitHub (p. 29) |

## 2. Reported results (numbers to cite)

| Metric | Value | Where |
|---|---|---|
| Encryption, 1 MB | 245.7 ± 18.4 ms (4.07 MB/s) | Table 5, Fig. 7 |
| Decryption, 1 MB | 198.3 ± 15.2 ms | Table 5 |
| Storage overhead | 7.3% mean, 5.2% asymptotic > 10 MB | Fig. 14 |
| `registerFile` | 243,187 gas; 287.5 ± 42.3 ms on Ganache; 15.3 ± 4.7 s on Sepolia | Tables 3, 4 |
| `verifyIntegrity` | 12.3 ± 2.1 ms on Ganache; 1.1 ± 0.4 s on Sepolia (RPC round trip) | Tables 3, 4 |
| Throughput | 85 TPS per group (Ganache) | p. 17 |
| Keyword search, 100 files | 847 ms (Paillier decryption 87.7%) | p. 23 |
| Tamper detection | "100% success in detecting tampered data across 500 integrity challenges" | Discussion, p. 25 |
| Traceability | "correct identification of malicious actors in all 50 simulated attack scenarios", mean 1.2 s | p. 25 |
| Collusion resistance | R_c = 0.0491 vs. predicted 0.0488 | p. 25 |

## 3. Limitations the authors acknowledge

- **L1 Ganache is optimistic.** Instant mining in a single-node network; production latency would be 1–3 s (Fabric) to 12–30 s (mainnet) (pp. 16–17).
- **L2 Consensus-delay race.** Between upload and hash anchoring "an adversary with network-level access could substitute file content before hash registration completes"; a commit-reveal pre-registration is proposed, not implemented (p. 26).
- **L3 Static adversaries.** Honest-but-curious, static coalitions; adaptive adversaries and Byzantine consensus manipulation are outside the threat model (pp. 25–26).
- **L4 GDPR erasure** conflicts with blockchain immutability (p. 28).
- **L5 Key separation.** The AES key is also the HMAC key; HKDF is future work (p. 10).
- **L6 Post-quantum** vulnerability of ECC and Paillier (p. 28).
- **L7 Metadata privacy** (sizes, timestamps, access patterns) is observable (p. 28).
- In their own literature review they note that blockchain-integrity work "neglects adaptive adversary models ... selectively corrupting off-chain data synchronized with on-chain hashes" (p. 2), and that no study verifies "immutable audit logs" for compliance (p. 7).

## 4. Gaps we identified independently

These are **our** observations, based on the paper's description. We have
not run their code. The paper must present them as our reading.

- **G1 Integrity covers registration-time state only.** One hash per file is registered once. The paper describes no way to anchor a legitimate update, keep versions, or restore an earlier version, so after an authorised change the on-chain reference no longer describes the current content.
- **G2 No operation history for content.** The on-chain events record registration and access-control changes. Uploads of new content, restores, deletions and verifications are not recorded, so tampering with the *history* (deleting, reordering or truncating events, rollback to an older consistent state) is not addressed.
- **G3 No change report.** A TAMPERED result says that something changed, not what.
- **G4 Detection is not evaluated against graded attackers.** "500 integrity challenges" and "50 simulated attack scenarios" are reported without attack types, attacker capabilities, false-positive rates or an ablation of which mechanism detects what.
- **G5 Anchoring cost per file.** Each registration is a blockchain transaction (287.5 ms on Ganache, 15.3 s on Sepolia, 243,187 gas). The cost cannot be amortised over many operations.
- **G6 The evaluated anchor is simulated.** Immutability rests on Ganache, a single node under the experimenter's control. This is the same kind of assumption our checkpoint store makes, and both papers should say so.

## 5. What this means for our paper

1. **Scope.** Ahmed et al. address confidentiality, search and integrity. We address **integrity and history only**; confidentiality is out of scope. The two are complementary: our checks can run over ciphertext objects.
2. **Positioning.** Their blockchain anchor and our checkpoint store play the same role: a trust anchor outside the attacker's reach. We anchor the **whole authenticated operation history** (every version's digest is bound into it) and amortise anchoring over *I* records, instead of anchoring one hash per file at registration.
3. **Comparison is qualitative plus order-of-magnitude.** We did not reimplement their system. Cost figures are from different hardware and must be labelled "reported" vs. "measured".
4. **Their reported detection maps to our A1 class.** Recomputing a content hash against a trusted reference detects content modification; our B0 and all variants detect A1 attacks 100% too. What their evaluation does not show is behaviour under database, log and key compromise (A2–A5), which is where our ablation adds evidence.
5. **Our checkpoint store could be a blockchain.** Writing checkpoints to a contract like `FileRegistry` at interval *I* would combine their anchor with our history; measuring that is future work.

## 6. Mapping gaps to our framework

| Gap | Addressed by |
|---|---|
| G1 registration-time only | Append-only versions; each version's digest is bound into the log |
| G2 no content history | HMAC-authenticated hash-chained log of every state change; checkpoints against truncation and rollback |
| G3 no change report | Line- and word-level comparison of verified text versions |
| G4 no graded evaluation | 24 attacks, A1–A5, 870 trials, 60 clean systems, 4-variant ablation |
| G5 per-file anchoring cost | Checkpoint interval *I* amortises anchoring over many records |
| G6 simulated anchor | Stated as an assumption; two attacks that exploit a deletable anchor are included and succeed |
