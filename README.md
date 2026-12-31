# csvs-seal — Cryptographically Self-Verifying Systems (CSVS-v6)

Reference implementation of the protocol in

> **Cryptographically Self-Verifying Systems: Backend-Blind Verifiability in Adversarial Environments**
> Juan Rodríguez Monti, version 7 (December 2026), [doi:10.5281/zenodo.18331268](https://doi.org/10.5281/zenodo.18331268) (all versions). Source and PDF in [`paper/`](paper/).

A submitter seals a report to a disclosure authority. A blind platform stores it, checks its
structure, logs it, and signs a receipt, but it can never read it. At the publication
event anyone can check who wrote it, that it was not changed, and when it existed. If a
sealed report is not opened by its deadline, a public judge says who deviated: the platform, the
submitter, or the authority. One situation resolves only to a pair, submitter or authority.

The judge has no clock. Dates come from a public record whose heads are cosigned by independent
witnesses, and deadlines from the report and the program's pinned policy.

The suite is post-quantum: HPKE with ML-KEM-768, ML-DSA-65 signatures, AES-256-GCM, and
SHA3-256, through `cryptography` ≥ 50 (OpenSSL 4).

> **Status.** A research reference, not a hardened product. The composition has not been
> audited. The pure-Python ML-KEM encapsulation is not constant-time; it runs on the
> submitter's own device, over the submitter's own coins.

## Install and check

```bash
pip install .                    # one runtime dependency: cryptography>=50
python -m unittest discover -s tests
csvs-seal kat                    # the known-answer vector of paper Appendix B
csvs-seal demo                   # the coordinated-disclosure story, offline
csvs-seal attack-demo            # every attack of paper Section 8.5, computed live
csvs-seal matrix                 # 728 combinations of honest and deviating behaviors
csvs-seal bench                  # the timing tables of paper Section 8
```

## Workflow

```bash
# the public record: witnesses run by different parties, and a pinned configuration
csvs-seal keygen --role witness -o w1.key                   # likewise w2, w3, w4
csvs-seal witness-serve --key w1.key --origin record.example/csvs --state w1.state
csvs-seal record-config --origin record.example/csvs --quorum 3 \
  --witness w1.key.pub --witness w2.key.pub --witness w3.key.pub \
  --witness w4.key.pub -o record.cfg
csvs-seal record-serve --record-config record.cfg --state record.state \
  --witness <URL 1> --witness <URL 2> --witness <URL 3> --witness <URL 4>

# below, $R stands for: --record <record URL> --record-config record.cfg
# program: key and policy in days, manifest, and the one pin to distribute out of band
csvs-seal authority-keygen --record-config record.cfg \
  --min-embargo 30 --service 7 --filing 1 -o acme.key
csvs-seal manifest --key acme.key --program acme -o acme.manifest --pin acme.pin

# platform: a signing key and the blind service, which also answers MISSING complaints
csvs-seal keygen --role infrastructure -o platform.key
csvs-seal serve --key platform.key --program acme --manifest acme.manifest \
  --context acme.example/bugbounty --state platform-state $R

# researcher: seal with a publication date; submit = timestamp, send, file in the record
csvs-seal keygen -o me.key
csvs-seal seal --key me.key --manifest acme.manifest --pin acme.pin \
  --context acme.example/bugbounty --publish-on 2027-04-01 \
  --field title="IDOR in /api/invoices" --field asset=api.acme.example \
  --field weakness=CWE-639 --field details="..." \
  -o report.csvs --bundle report.bundle
csvs-seal submit --artifact report.csvs --key me.key --program acme \
  --platform-pub platform.key.pub --url <platform URL> \
  --timestamp --tsa <TSA URL> $R -o report.receipt

# program: collect filings, report missing ones, open privately, publish by the deadline
csvs-seal watch --key acme.key --url <platform URL> \
  --platform-pub platform.key.pub --context acme.example/bugbounty --out inbox $R
csvs-seal open --key acme.key --artifact inbox/<H_art>.csvs \
  --sub-pub inbox/<H_art>.pub -o report.open
csvs-seal publish --statement report.open $R

# anyone, at any time: the judge reads the dates itself
csvs-seal judge --artifact report.csvs --url <platform URL> --manifest acme.manifest \
  --pin acme.pin --platform-pub platform.key.pub --context acme.example/bugbounty $R
```

`tests/e2e.sh` runs this sequence against local services. For offline use,
`csvs-seal tsa-serve --dir tsa` runs a local RFC 3161 TSA, and `--local-tsa tsa` stamps without
a server. The local TSA, and witnesses you start yourself, are demo conveniences: a record is
only as trustworthy as the independence of the organizations that run its witnesses.

* The publication deadline is the latest of the date the researcher signed, the filing date plus
  the program's minimum embargo, and any extension both sides signed (`extend-sign`, `extend`).
* If the platform refuses the report, or returns a receipt that is not signed by its pinned key or
  names another artifact, authority or context, `submit` files the artifact itself in the record.
* `csvs-seal duplicate` refuses until both reports are open in the record. An earlier statement
  would let a platform confirm a guess about a sealed report.
* If the program claims a report "did not decrypt" when it did, run `csvs-seal dispute` at once
  and `csvs-seal refute --disclose` **at the deadline**. Releasing the coins discloses the report;
  without `--disclose` the command writes a file for an arbiter instead.

## Layout

| Module | Paper | Contents |
|---|---|---|
| `encoding.py` | §5.1 | length-prefixed encoding, labels, `H`, `MAC` |
| `merkle.py` | §5.2, §7 | RFC 9162 tree head, inclusion and consistency proofs over SHA3-256 |
| `commit.py` | §5.2 | blinded field-level commitments, partial openings |
| `mlkem_py.py` | Remark 3 | deterministic ML-KEM-768 encapsulation (FIPS 203 Alg. 14, 17) |
| `hpke.py` | §5.3 | HPKE base-mode key schedule, seal/open, export |
| `artifact.py` | §5.3–5.6 | Submit, Ingest, Reveal, Verify, chain state |
| `statements.py` | §5.5 | OPEN, REJECT, RELEASE, DUPLICATE, MISSING, disputes, refutations, extensions, receipts |
| `record.py` | §7.2 | the witnessed public record, its witnesses, HTTP servers and clients |
| `roles.py` | §5.7 | what an honest authority and an honest platform owe the record |
| `judge.py` | §6.4 | the public judge and its verdicts |
| `platform.py` | §10 | the blind platform, HTTP API and client, the monitor |
| `rfc3161.py` | §7.1 | RFC 3161 requests, verification, a local TSA |
| `attacks.py` | §8.5 | `EvilPlatform` and the attack table |
| `matrix.py` | §8.5 | every combination of behaviors, with fairness and completeness checked |
| `kat.py`, `kat/` | App. B | the vector; `kat/independent_kat.py` recomputes it with other ML-KEM/ML-DSA code |

Not implemented: interoperation with Rekor, SCITT or C2SP witness networks, threshold or
timelock authorities, and zero-knowledge refutation. The paper treats these as recommendations or future work.

## Earlier code

`legacy/csvs_v2.py` is the reference code of paper version 2 (classical placeholders,
DOI [10.5281/zenodo.18371761](https://doi.org/10.5281/zenodo.18371761)). It does not
implement this protocol.

## Changes

See [`CHANGELOG.md`](CHANGELOG.md). Artifacts of CSVS-v5 and CSVS-v6 do not interoperate.
Receipts of release 6 and release 7 do not either; artifacts of those two releases do.

## License

MIT. See [`LICENSE`](LICENSE).
