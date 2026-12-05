#!/bin/sh
# Builds the claims settlement batch programs with GnuCOBOL against an ICSF stub and runs the daily
# job end to end: wrap the file key for the bank (CLMKWRAP), sign the payment file (CLMSIGN), then
# the bank side unwraps and verifies (CLMRECV) and the audit job re-verifies (CLMAUDIT). A tampered
# payment file must be rejected.
#
#   ICSF_STUB=/path/to/icsfstub.c sh test/run-tests.sh
#
# The stub simulates ICSF on machines without z/OS (qubit-proof ships it in helpers/cobol/test). Any
# QP*.cbl wrappers in src/ are linked in. PQ settings (PQ_SIGN_SECRET_LABEL, ...) are read from the
# environment, as on z/OS through the LE ENVAR runtime option.
set -eu
HERE=$(cd "$(dirname "$0")/.." && pwd)
STUB=${ICSF_STUB:-$HERE/../../helpers/cobol/test/icsfstub.c}
WORK=$(mktemp -d "${TMPDIR:-/tmp}/claims-test.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
FLAGS="-std=ibm -fstatic-call -A -Wno-invalid-source-encoding"
WRAPPERS=$(ls "$HERE"/src/QP*.cbl 2>/dev/null || true)

for p in CLMKWRAP CLMSIGN CLMRECV CLMAUDIT; do
  # shellcheck disable=SC2086
  cobc -x $FLAGS "$HERE/src/$p.cbl" "$HERE/src/CLMKCV.cbl" $WRAPPERS "$STUB" -o "$WORK/$p"
done

export DD_PAYFILE="$WORK/payfile" DD_SIGFILE="$WORK/sigfile" DD_KEYFILE="$WORK/keyfile"
i=1
: > "$DD_PAYFILE"
while [ $i -le 5 ]; do
  printf '%-80s' "CLM2026120400$i PAYEE-$i ACCT 0000123456$i AMOUNT 0000$((i * 1234)).55 USD" >> "$DD_PAYFILE"
  i=$((i + 1))
done

fail() { echo "FAIL: $*"; exit 1; }
"$WORK/CLMKWRAP" | tee "$WORK/kwrap.out"
"$WORK/CLMSIGN" | tee "$WORK/sign.out"
"$WORK/CLMRECV" | tee "$WORK/recv.out" || fail "CLMRECV ended with return code $?"
"$WORK/CLMAUDIT" | tee "$WORK/audit.out"

sent=$(sed -n 's/.*FILE KEY KCV=\([0-9A-F]*\).*/\1/p' "$WORK/kwrap.out")
got=$(sed -n 's/.*FILE KEY KCV=\([0-9A-F]*\).*/\1/p' "$WORK/recv.out")
[ -n "$sent" ] && [ "$sent" = "$got" ] || fail "the bank recovered a different file key ($sent vs $got)"
grep -q 'SIGNATURE VERIFIED' "$WORK/recv.out" || fail "the bank did not verify the payment file"

# The audit job calls CSNDDSV through a data name. It understands classical signatures only, so once
# the signer produces hybrid signatures it rejects them until it is migrated too.
if [ -n "${PQ_SIGN_SECRET_LABEL:-}" ] && [ "${PQ_SIGN_MODE:-}" != "classical" ]; then
  grep -q 'ARCHIVED SIGNATURE REJECTED' "$WORK/audit.out" || fail "expected the unmigrated audit job to reject a hybrid signature"
  echo "NOTE: CLMAUDIT (dynamic CALL, not rewritten) rejects hybrid signatures until it is migrated"
else
  grep -q 'ARCHIVED SIGNATURE VERIFIED' "$WORK/audit.out" || fail "the audit job did not verify the signature"
fi

# Tamper with one payment amount: the bank must reject the file.
printf '9' | dd of="$DD_PAYFILE" bs=1 seek=60 conv=notrunc 2>/dev/null
if "$WORK/CLMRECV" > "$WORK/tamper.out"; then fail "a tampered payment file was accepted"; fi
grep -q 'SIGNATURE REJECTED' "$WORK/tamper.out" || fail "tampered file: unexpected output"
echo "PASS: key transport, signing, verification and tamper rejection"
