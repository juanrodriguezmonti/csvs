# Changelog

The paper and the code share version numbers from version 5 on.

## 7.0.0 (CSVS-v6, December 2026)

Paper: [10.5281/zenodo.25849380](https://doi.org/10.5281/zenodo.25849380). Version 7.1 of the paper,
[10.5281/zenodo.25850435](https://doi.org/10.5281/zenodo.25850435), has a new contact address and a
statement on the use of AI. The code does not change.

The protocol string stays `CSVS-v6`: artifacts, fingerprints and the known-answer vector do not
change. Receipts gain two fields, so receipts of 6.0.0 are not read. Details are in Appendix C of
the paper.

**Corrected**
- Receipts name the authority's fingerprint and the context. In 6.0.0 they named only a program,
  which the authority checked and the judge did not, so a platform could receipt a report under
  another program, withhold it, and get an honest authority blamed for silence.
- A junk `ARTIFACT` entry no longer counts as an answer to `MISSING`. In 6.0.0 it kept an honest
  platform from answering, and the judge blamed the platform.
- `DUPLICATE` waits until both artifacts are open in the record. An earlier one confirms a guess
  about a sealed report.
- The judge no longer stops on malformed entries. In 6.0.0 anyone could post a receipt with an
  oversized integer, and an authority a `REJECT` without a readable type, and the judge raised an
  exception instead of giving a verdict. Such a receipt also stopped the authority's `watch`.
- The paper says where the submitter's key travels: beside the artifact, as `enc(artifact, vk_sub)`.

**Changed commands**
- `submit` requires `--platform-pub` and files the artifact itself if the receipt does not check.
- `duplicate` requires `--record` and `--record-config`. `watch` no longer takes `--program`.

**Tests**
- Misaddressed receipts, junk filings, malformed entries, and the `DUPLICATE` rule; the stranger in
  the behaviour matrix now files junk, with a negative control.

## 6.0.0 (CSVS-v6, December 2026)

Artifacts of CSVS-v5 and CSVS-v6 do not interoperate. Details are in Appendix C of the paper.

**Corrected**
- Released coins count only in a refutation signed by the submitter. In v5 anyone could hand in
  random coins and get an honest submitter blamed.
- The publication date is in the signed transcript, bounded by a minimum embargo in the program's
  pinned policy. In v5 the judge took "the date has passed" as a flag.
- RFC 3161 timestamps are no longer treated as publication. Dates, deadlines and absences come
  from a public record cosigned by witnesses.
- The judge takes the submitter's key from the artifact that passes Ingest, not as an input.

**Moved**
- The repository is now `github.com/juanrodriguezmonti/csvs`.

**Added**
- `record.py`, `roles.py`, `matrix.py`; direct filing when the platform refuses; MISSING
  complaints and the service window; extensions signed by both sides; the filing window for
  timestamp priority; commands `record-config`, `record-serve`, `witness-serve`, `watch`,
  `extend-sign`, `extend`, `matrix`.
- Partial openings in the Backend Blindness game and its proof.
- An authority that never answers is named individually.

## 5.0.0 (CSVS-v5, December 2026)

Paper: [10.5281/zenodo.25844168](https://doi.org/10.5281/zenodo.25844168). Its Appendix C has the full list.

- First release of `csvs-seal`. Versions before it reported results of an implementation that was
  not available.
- The Backend Blindness game accepts artifacts under any key and returns release material; the
  bound of Theorem 1 is corrected; INT-CTXT is no longer an assumption.
- Attribution is accountability (fairness and completeness) with a public judge, joint verdicts,
  and a four-way case analysis of rejections.
- A submitter without retained coins is no longer blamed by default for a false rejection.
- Dispute evidence is released at the publication event or to an arbiter.
- The chain genesis is defined and scoped to the program context.
- The case study says that the program reads reports on arrival; procurement is a target, not a
  supported case.
- Corrected: signature share of generation time, cause of the 44x expansion, the abbreviated
  known-answer vector.

## October 2026 draft (CSVS-v3)

Not published on Zenodo. Version 5 lists its changes against this draft.

- The signature covers the ciphertext body, closing a deniable corruption channel present since v1.
- Key confirmation; HPKE instead of a hand-rolled KEM-DEM; multi-challenge game with a reveal
  oracle; commitment hiding from a PRF; canonical encoding; field-level commitments.

## Earlier versions on Zenodo

Superseded.

- Version 3, March 2026: [10.5281/zenodo.18876955](https://doi.org/10.5281/zenodo.18876955)
- Version 2, January 2026: [10.5281/zenodo.18371761](https://doi.org/10.5281/zenodo.18371761).
  Its reference code is `legacy/csvs_v2.py`.
- Version 1, January 2026: [10.5281/zenodo.18331269](https://doi.org/10.5281/zenodo.18331269)
