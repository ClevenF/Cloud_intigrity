# Analysis of Imran et al. (2017), related work

> This was the base paper of the first draft. The assigned base paper is now
> Ahmed, Zubair & Tawfik (2026); see [base_paper_analysis.md](base_paper_analysis.md).
> Imran et al. is still cited in the paper as related work on provenance-based integrity checking.

**Paper:** M. Imran, H. Hlavacs, I. U. Haq, B. Jan, F. A. Khan, A. Ahmad,
"Provenance based data integrity checking and verification in cloud environments,"
*PLOS ONE*, vol. 12, no. 5, e0177576, 2017. doi:10.1371/journal.pone.0177576

> **Source note.** This analysis was made from the publisher's HTML full text.
> Tables 3–5 (hardware, comparisons) and Eq 1 (per-object cost) were not in the
> extracted text and have **not** been reviewed. Before quoting anything below in
> the paper, check it against the PDF.

## 1. What the paper actually does

| Aspect | What the paper describes |
|---|---|
| Architecture | Three phases: **ProvRecorder** (collects provenance), **ProvManager** (stores it), **IntegrityTracker** (an "Integrity Service" web service with QueryProcessor, GetProvenance, ComputeProof, DeliverResults). |
| Provenance capture | Interception in SOA middleware (builds on the authors' earlier Axis2/Mule work), at the client, middleware and server layers. |
| What is recorded | Client: file name, size. Server: owner, file location. Middleware: service name, operation timestamps. The paper calls Table 2 only "a subset of the information collected." |
| Granularity | Explicitly **coarse-grained** ("We calculate coarse grained provenance which keeps the computation overhead minimal"), stored using a link-based approach. |
| Storage of provenance | XML file, grouped by layer and operation. "We chose to store XML files along with the original data because of ease of access and low computation overheard." |
| Integrity decision | ComputeProof compares "the provenance information extracted in GetProvenance stage with the metadata of the original items." It gives **no formal decision rule**. |
| Cryptography | **None.** The paper presents not needing key generation, hashing, MACs or a third-party auditor (TPA) as an advantage over PDP/POR-style schemes. |
| Testbed | Eucalyptus private cloud with the Walrus storage service, a DataStore application, and three machines. |
| Evaluation | Provenance collection time for 200–1000 objects ("when the numbers of objects are 200, elapsed time is 16 seconds"). About 1.8 KB storage per provenance item. An integrity test where metadata (owner, permissions, location, page count) was changed by hand, after which "misplaced, missing or changed data was highlighted." |

## 2. Limitations the authors acknowledge

These come from the paper itself and can be cited as such.

- **A1 Coarse granularity.** "we will not be able to find the exact word added to the original document". The scheme shows *that* something changed, not *what* changed.
- **A2 Where provenance is stored.** Keeping the XML next to the data was a deliberate choice for ease of access. The authors frame the downside in terms of robustness, not as an adversarial threat.
- **A3 Evaluation conditions.** Modifications were made by hand in a private testbed.

Future work the authors suggest:

- **F1** Combine with a fine-grained scheme such as PASS to form a hybrid approach.
- **F2** Use Akhtar et al.'s secure-provenance mechanism "as an extension to our work for securing the provenance storage."

## 3. Gaps we identified independently

These are **our** observations. They are not claims made by the authors, and they must be presented that way.

- **G1 No cryptographic binding to file content.** Integrity is judged by comparing metadata attributes such as name, size, owner, location and timestamps. A content change that leaves those attributes unchanged (for example, a same-size byte substitution) is not shown to be detected. *This is an inference from the description; we have not tested it on their system.*
- **G2 Provenance is not tamper-evident.** The XML carries no MAC, signature or hash chain. Anyone with write access to the storage location can change both the data and its provenance consistently. F2 points in this direction without implementing it.
- **G3 No protection of ordering or completeness.** Nothing detects deleted, inserted, reordered or truncated provenance entries, or a rollback to an older consistent state.
- **G4 No detection metrics.** The paper reports no detection rate, false positives or false negatives, no systematic tampering scenarios, and no quantitative baseline comparison.
- **G5 No version preservation.** Earlier contents cannot be restored or compared. Provenance records *that* operations happened but keeps no copy of the content.

## 4. What this means for our project

1. **Our Phase 1 is not a reproduction of the base paper.** The paper deliberately avoids hashing, while our Phase 1 uses conventional SHA-256 reference-digest verification. This makes Phase 1 the **baseline** for Phase 6. We cannot run the original system (Eucalyptus/Walrus with middleware interception), so any comparison with the paper itself is *qualitative*, based on capabilities, and the paper must say so.
2. **Recording an operation history is not new by itself.** The base paper already does this, so our contribution has to be what it lacks: content-bound digests (G1), tamper-evident authenticated history (G2, G3), fine-grained diffs (A1, F1), version restore (G5), and measured detection rates (G4).
3. **Refined problem statement (draft).** Provenance-based integrity checking, as in Imran et al. (2017), records an operation history but neither binds that history to file content nor protects it against an attacker who can write to the store. We examine whether content digests, versioning and an HMAC-authenticated hash-chained log with independent checkpoints can detect file *and* history tampering at low overhead.
4. **Novelty, as resolved in Phase 7.** Secure audit logs with hash chains and MACs [Schneier–Kelsey, Crosby–Wallach], secure provenance [Hasan et al.] and signed log digests in production [AWS CloudTrail] are established. The contribution is therefore stated as an integration plus a capability-graded ablation evaluation, not as a new mechanism. See [literature_review.md](literature_review.md).

## 5. Mapping gaps to phases

| Gap / limitation | Addressed in |
|---|---|
| G1 content binding | Phase 1 (SHA-256 reference digests) |
| A1, F1 fine granularity; G5 versions | Phase 2 |
| G2, G3 tamper-evident history | Phases 3–4 |
| A3, G4 evaluation | Phases 5–6 |
