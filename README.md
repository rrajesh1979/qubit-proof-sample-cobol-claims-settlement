# Claims settlement (COBOL, IBM z/OS ICSF)

A small batch job set from an insurer's claims settlement run. Every day it wraps a fresh AES-256 file
key for the bank with the bank's RSA public key and signs the payment file with an RSA key, both through
IBM ICSF callable services. It is a qubit-proof sample: the ICSF calls are the quantum-vulnerable shapes
the COBOL fixers handle.

| Program | What it does | ICSF services | qubit-proof |
|---|---|---|---|
| `src/CLMKWRAP.cbl` | Generates the file key, wraps it for the bank | `CSNBRNGL`, `CSNDPKE` (RSA OAEP) | `CALL 'CSNDPKE'` rewritten to `CALL 'QPPKE'` |
| `src/CLMSIGN.cbl` | Hashes and signs the payment file | `CSNBOWH`, `CSNDDSG` (RSA PKCS #1 v1.5) | `CALL 'CSNDDSG'` rewritten to `CALL 'QPDSG'` |
| `src/CLMRECV.cbl` | Bank side: unwraps the key, verifies the file | `CSNDPKD`, `CSNBOWH`, `CSNDDSV` | rewritten to `QPPKD` / `QPDSV` |
| `src/CLMAUDIT.cbl` | Re-verifies archived signatures | `CSNDDSV` called through a data name | refused: dynamic `CALL WS-ICSF-VERIFY` |
| `src/CLMKCV.cbl` | Key check value for operators | `CSNBOWH` | not quantum-relevant |

`jcl/CLMSETL.jcl` shows how the job runs on z/OS.

## Tests

There is no z/OS here, so the tests build the programs with GnuCOBOL against qubit-proof's ICSF stub
(`helpers/cobol/test/icsfstub.c`) and run the job end to end:

```sh
sh test/run-tests.sh
```

The stub imitates the ICSF services; it is not cryptography. On z/OS, run the job against real ICSF.
