       IDENTIFICATION DIVISION.
       PROGRAM-ID. QPPKE.
      *----------------------------------------------------------------
      * qubit-proof wrapper for ICSF PKA Encrypt (RSA key transport).
      * Same parameter list as CSNDPKE: change only the program name.
      *
      * PQ_KEY_WRAP_PUBLIC_LABEL not set: calls CSNDPKE with the
      *   caller's parameters, nothing else (merging changes nothing).
      * PQ_KEY_WRAP_PUBLIC_LABEL set (PKDS label of an ML-KEM public
      *   key): wraps the key value so that both RSA and ML-KEM must be
      *   broken to recover it. Output format (lengths are 2-byte
      *   big-endian):
      *     X'51504B5781' ("QPKW" in ASCII, version X'81')
      *     | len C | C = CSNDPKE(caller's rules and RSA key, R)
      *     | len K | K = ML-KEM ciphertext from CSNDPKE
      *     | len V | V XOR OKM(1:len V) | 32-byte HMAC-SHA256 tag
      *   R is 32 random bytes from CSNBRNGL, S the ML-KEM shared
      *   secret, OKM = HKDF-SHA256(S | R, "qubit-proof/key-wrap/z1"
      *   | SHA-256(header to len V), len V + 32), and the tag is
      *   HMAC-SHA256(OKM(len V + 1:32), everything before the tag).
      * KEY_WRAP_MODE=rsa: CSNDPKE only (rollback).
      * KEY_WRAP_MODE=hybrid: hybrid required, fails without the label
      *   or for calls it cannot wrap (return code 8).
      * PQ_ICSF_KEM_RULES: rule array for the ML-KEM call, default
      *   ZERO-PAD RANDOM CLEAR.
      * Only RSA key transport with PKCSOAEP, PKOAEP2 or PKCS-1.2 and
      * no symmetric key identifier is wrapped; other calls pass
      * through unchanged.
      * If PKA_enciphered_keyvalue_length is too small for the hybrid
      * value: return code 8, reason code 3003, the length is set to
      * the size needed and the output field is not written.
      * Certified template: do not edit. See helpers/cobol/README.md.
      *----------------------------------------------------------------
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-WARNED               PIC X VALUE 'N'.
       01  WS-CFG-NAME             PIC X(32).
       01  WS-CFG-VALUE            PIC X(64).
       01  WS-CFG-LEN              PIC S9(9) BINARY.
       01  WS-MODE                 PIC X(16).
       01  WS-LABEL                PIC X(64).
       01  WS-LABEL-LEN            PIC S9(9) BINARY.
       01  WS-KEY-LEN              PIC S9(9) BINARY VALUE 64.
       01  WS-RULES-CFG            PIC X(64).
       01  WS-PQ-COUNT             PIC S9(9) BINARY.
       01  WS-PQ-RULES.
           05  WS-PQ-RULE          PIC X(8) OCCURS 8 TIMES.
       01  WS-RNG-COUNT            PIC S9(9) BINARY VALUE 1.
       01  WS-RNG-RULE             PIC X(8) VALUE 'RANDOM  '.
       01  WS-ZERO                 PIC S9(9) BINARY VALUE 0.
       01  WS-DUMMY                PIC X(64) VALUE SPACES.
       01  WS-I                    PIC S9(9) BINARY.
       01  WS-SUPPORTED            PIC X.
       01  WS-OK                   PIC X.
       01  WS-RC                   PIC S9(9) BINARY.
       01  WS-RSN                  PIC S9(9) BINARY.
       01  WS-R-LEN                PIC S9(9) BINARY.
       01  WS-R                    PIC X(32).
       01  WS-C-LEN                PIC S9(9) BINARY.
       01  WS-C                    PIC X(1024).
       01  WS-SS-LEN               PIC S9(9) BINARY.
       01  WS-SS                   PIC X(32).
       01  WS-CT-LEN               PIC S9(9) BINARY.
       01  WS-CT                   PIC X(1600).
       01  WS-HEADER               PIC X(5) VALUE X'51504B5781'.
       01  WS-INFO-TAG             PIC X(23) VALUE
           X'71756269742D70726F6F662F6B65792D777261702F7A31'.
       01  WS-OUT                  PIC X(4000).
       01  WS-POS                  PIC S9(9) BINARY.
       01  WS-PREFIX-LEN           PIC S9(9) BINARY.
       01  WS-NEED                 PIC S9(9) BINARY.
       01  WS-U16                  PIC S9(9) BINARY.
       01  WS-HI                   PIC S9(9) BINARY.
       01  WS-LO                   PIC S9(9) BINARY.
       01  WS-FN                   PIC X(8).
       01  WS-A-LEN                PIC S9(9) BINARY.
       01  WS-A                    PIC X(4000).
       01  WS-B-LEN                PIC S9(9) BINARY.
       01  WS-B                    PIC X(4000).
       01  WS-O-LEN                PIC S9(9) BINARY.
       01  WS-O                    PIC X(1100).
       01  WS-OKM                  PIC X(1100).
       01  WS-TH                   PIC X(32).
       LINKAGE SECTION.
       01  LK-RC                   PIC S9(9) BINARY.
       01  LK-RSN                  PIC S9(9) BINARY.
       01  LK-EXIT-LEN             PIC S9(9) BINARY.
       01  LK-EXIT                 PIC X(4).
       01  LK-RULE-COUNT           PIC S9(9) BINARY.
       01  LK-RULES.
           05  LK-RULE             PIC X(8) OCCURS 8 TIMES.
       01  LK-KV-LEN               PIC S9(9) BINARY.
       01  LK-KV                   PIC X(512).
       01  LK-SYM-LEN              PIC S9(9) BINARY.
       01  LK-SYM                  PIC X(64).
       01  LK-KEY-LEN              PIC S9(9) BINARY.
       01  LK-KEY                  PIC X(64).
       01  LK-ENC-LEN              PIC S9(9) BINARY.
       01  LK-ENC                  PIC X(32000).
       PROCEDURE DIVISION USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                LK-RULE-COUNT LK-RULES
                                LK-KV-LEN LK-KV
                                LK-SYM-LEN LK-SYM
                                LK-KEY-LEN LK-KEY
                                LK-ENC-LEN LK-ENC.
       MAIN-PARA.
           PERFORM READ-CONFIG
           PERFORM CHECK-SHAPE
           EVALUATE TRUE
               WHEN WS-MODE = 'rsa'
                   PERFORM CLASSICAL-ONLY
               WHEN WS-LABEL-LEN = 0 AND WS-MODE = 'hybrid'
                   MOVE 20817 TO WS-RSN
                   PERFORM FAIL
               WHEN WS-LABEL-LEN = 0
                   PERFORM WARN-ONCE
                   PERFORM CLASSICAL-ONLY
               WHEN WS-SUPPORTED = 'N' AND WS-MODE = 'hybrid'
                   MOVE 20818 TO WS-RSN
                   PERFORM FAIL
               WHEN WS-SUPPORTED = 'N'
                   PERFORM CLASSICAL-ONLY
               WHEN OTHER
                   PERFORM HYBRID-WRAP
           END-EVALUATE
           GOBACK.

       CLASSICAL-ONLY.
           CALL 'CSNDPKE' USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                LK-RULE-COUNT LK-RULES
                                LK-KV-LEN LK-KV
                                LK-SYM-LEN LK-SYM
                                LK-KEY-LEN LK-KEY
                                LK-ENC-LEN LK-ENC.

       FAIL.
           MOVE 'N' TO WS-OK
           MOVE 8 TO LK-RC
           MOVE WS-RSN TO LK-RSN
           MOVE 8 TO RETURN-CODE.

       FAIL-WITH-RC.
           MOVE 'N' TO WS-OK
           MOVE WS-RC TO LK-RC
           MOVE WS-RSN TO LK-RSN
           MOVE WS-RC TO RETURN-CODE.

      * Only RSA key transport of a clear key value is wrapped.
       CHECK-SHAPE.
           MOVE 'N' TO WS-SUPPORTED
           IF LK-RULE-COUNT >= 1 AND LK-RULE-COUNT <= 8
              AND LK-SYM-LEN = 0
              AND LK-KV-LEN >= 1 AND LK-KV-LEN <= 512
               PERFORM VARYING WS-I FROM 1 BY 1
                       UNTIL WS-I > LK-RULE-COUNT
                   IF LK-RULE(WS-I) = 'PKCSOAEP' OR 'PKOAEP2 '
                                   OR 'PKCS-1.2'
                       MOVE 'Y' TO WS-SUPPORTED
                   END-IF
               END-PERFORM
               PERFORM VARYING WS-I FROM 1 BY 1
                       UNTIL WS-I > LK-RULE-COUNT
                   IF LK-RULE(WS-I) = 'RANDOM  ' OR 'ZERO-PAD'
                       MOVE 'N' TO WS-SUPPORTED
                   END-IF
               END-PERFORM
           END-IF.

       HYBRID-WRAP.
           MOVE 'Y' TO WS-OK
           PERFORM RSA-PART
           IF WS-OK = 'Y'
               PERFORM KEM-PART
           END-IF
           IF WS-OK = 'Y'
               PERFORM BUILD-PREFIX
           END-IF
           IF WS-OK = 'Y'
               PERFORM DERIVE-KEYS
           END-IF
           IF WS-OK = 'Y'
               PERFORM SEAL-VALUE
           END-IF
           IF WS-OK = 'Y'
               MOVE WS-OUT(1:WS-NEED) TO LK-ENC(1:WS-NEED)
               MOVE WS-NEED TO LK-ENC-LEN
               MOVE LK-RC TO RETURN-CODE
           END-IF.

      * R: 32 random bytes, encrypted with the caller's RSA key.
       RSA-PART.
           MOVE 32 TO WS-R-LEN
           CALL 'CSNBRNGL' USING WS-RC WS-RSN LK-EXIT-LEN LK-EXIT
                                 WS-RNG-COUNT WS-RNG-RULE
                                 WS-ZERO WS-DUMMY WS-R-LEN WS-R
           IF WS-RC NOT = 0 OR WS-R-LEN NOT = 32
               IF WS-RC = 0
                   MOVE 20819 TO WS-RSN
               END-IF
               PERFORM FAIL
           ELSE
               MOVE 32 TO WS-R-LEN
               MOVE 1024 TO WS-C-LEN
               CALL 'CSNDPKE' USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                    LK-RULE-COUNT LK-RULES
                                    WS-R-LEN WS-R
                                    LK-SYM-LEN LK-SYM
                                    LK-KEY-LEN LK-KEY
                                    WS-C-LEN WS-C
               IF LK-RC > 4
                   MOVE LK-RC TO RETURN-CODE
                   MOVE 'N' TO WS-OK
               END-IF
           END-IF.

      * S and K: ML-KEM encapsulation with the configured key.
       KEM-PART.
           MOVE 32 TO WS-SS-LEN
           MOVE 1600 TO WS-CT-LEN
           CALL 'CSNDPKE' USING WS-RC WS-RSN LK-EXIT-LEN LK-EXIT
                                WS-PQ-COUNT WS-PQ-RULES
                                WS-SS-LEN WS-SS
                                WS-ZERO WS-DUMMY
                                WS-KEY-LEN WS-LABEL
                                WS-CT-LEN WS-CT
           EVALUATE TRUE
               WHEN WS-RC NOT = 0
                   PERFORM FAIL-WITH-RC
               WHEN WS-SS-LEN NOT = 32
                 OR WS-C-LEN < 1 OR WS-C-LEN > 1024
                 OR WS-CT-LEN < 1 OR WS-CT-LEN > 1600
                   MOVE 20819 TO WS-RSN
                   PERFORM FAIL
           END-EVALUATE.

      * Prefix: header | len C | C | len K | K | len V.
       BUILD-PREFIX.
           MOVE WS-HEADER TO WS-OUT(1:5)
           MOVE 6 TO WS-POS
           MOVE WS-C-LEN TO WS-U16
           PERFORM PUT-U16
           MOVE WS-C(1:WS-C-LEN) TO WS-OUT(WS-POS:WS-C-LEN)
           ADD WS-C-LEN TO WS-POS
           MOVE WS-CT-LEN TO WS-U16
           PERFORM PUT-U16
           MOVE WS-CT(1:WS-CT-LEN) TO WS-OUT(WS-POS:WS-CT-LEN)
           ADD WS-CT-LEN TO WS-POS
           MOVE LK-KV-LEN TO WS-U16
           PERFORM PUT-U16
           COMPUTE WS-PREFIX-LEN = WS-POS - 1
           COMPUTE WS-NEED = WS-PREFIX-LEN + LK-KV-LEN + 32
           IF LK-ENC-LEN < WS-NEED
               MOVE WS-NEED TO LK-ENC-LEN
               MOVE 3003 TO WS-RSN
               PERFORM FAIL
           END-IF.

      * OKM = HKDF(S | R, info | SHA-256(prefix), len V + 32).
       DERIVE-KEYS.
           MOVE 'SHA256  ' TO WS-FN
           MOVE WS-PREFIX-LEN TO WS-A-LEN
           MOVE WS-OUT(1:WS-PREFIX-LEN) TO WS-A(1:WS-PREFIX-LEN)
           PERFORM CALL-KDF
           IF WS-OK = 'Y'
               MOVE WS-O(1:32) TO WS-TH
               MOVE 'HKDF    ' TO WS-FN
               MOVE 64 TO WS-A-LEN
               MOVE WS-SS TO WS-A(1:32)
               MOVE WS-R TO WS-A(33:32)
               MOVE 55 TO WS-B-LEN
               MOVE WS-INFO-TAG TO WS-B(1:23)
               MOVE WS-TH TO WS-B(24:32)
               COMPUTE WS-O-LEN = LK-KV-LEN + 32
               PERFORM CALL-KDF
           END-IF
           IF WS-OK = 'Y'
               MOVE WS-O(1:WS-O-LEN) TO WS-OKM(1:WS-O-LEN)
           END-IF.

      * Body = V XOR OKM(1:len V); tag = HMAC over prefix | body.
       SEAL-VALUE.
           MOVE 'XOR     ' TO WS-FN
           MOVE LK-KV-LEN TO WS-A-LEN
           MOVE LK-KV(1:LK-KV-LEN) TO WS-A(1:LK-KV-LEN)
           MOVE LK-KV-LEN TO WS-B-LEN
           MOVE WS-OKM(1:LK-KV-LEN) TO WS-B(1:LK-KV-LEN)
           PERFORM CALL-KDF
           IF WS-OK = 'Y'
               MOVE WS-O(1:LK-KV-LEN) TO WS-OUT(WS-POS:LK-KV-LEN)
               ADD LK-KV-LEN TO WS-POS
               MOVE 'HMAC    ' TO WS-FN
               MOVE 32 TO WS-A-LEN
               MOVE WS-OKM(LK-KV-LEN + 1:32) TO WS-A(1:32)
               COMPUTE WS-B-LEN = WS-POS - 1
               MOVE WS-OUT(1:WS-B-LEN) TO WS-B(1:WS-B-LEN)
               PERFORM CALL-KDF
           END-IF
           IF WS-OK = 'Y'
               MOVE WS-O(1:32) TO WS-OUT(WS-POS:32)
           END-IF.

       CALL-KDF.
           CALL 'QPKDF' USING WS-FN WS-RC WS-RSN WS-A-LEN WS-A
                              WS-B-LEN WS-B WS-O-LEN WS-O
           IF WS-RC NOT = 0
               PERFORM FAIL-WITH-RC
           END-IF.

       PUT-U16.
           DIVIDE WS-U16 BY 256 GIVING WS-HI REMAINDER WS-LO
           MOVE FUNCTION CHAR(WS-HI + 1) TO WS-OUT(WS-POS:1)
           MOVE FUNCTION CHAR(WS-LO + 1) TO WS-OUT(WS-POS + 1:1)
           ADD 2 TO WS-POS.

       READ-CONFIG.
           MOVE 'KEY_WRAP_MODE' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-CFG-VALUE WS-CFG-LEN
           MOVE FUNCTION LOWER-CASE(WS-CFG-VALUE) TO WS-MODE
           MOVE 'PQ_KEY_WRAP_PUBLIC_LABEL' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-LABEL WS-LABEL-LEN
           MOVE 'PQ_ICSF_KEM_RULES' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-CFG-VALUE WS-CFG-LEN
           IF WS-CFG-LEN = 0
               MOVE 'ZERO-PAD RANDOM CLEAR' TO WS-CFG-VALUE
           END-IF
           MOVE FUNCTION UPPER-CASE(WS-CFG-VALUE) TO WS-RULES-CFG
           MOVE SPACES TO WS-PQ-RULES
           UNSTRING WS-RULES-CFG DELIMITED BY ALL SPACE
               INTO WS-PQ-RULE(1) WS-PQ-RULE(2) WS-PQ-RULE(3)
                    WS-PQ-RULE(4) WS-PQ-RULE(5) WS-PQ-RULE(6)
                    WS-PQ-RULE(7) WS-PQ-RULE(8)
           END-UNSTRING
           MOVE 0 TO WS-PQ-COUNT
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 8
               IF WS-PQ-RULE(WS-I) NOT = SPACES
                   ADD 1 TO WS-PQ-COUNT
               END-IF
           END-PERFORM.

       WARN-ONCE.
           IF WS-WARNED = 'N'
               MOVE 'Y' TO WS-WARNED
               DISPLAY 'qubit-proof QPPKE: PQ_KEY_WRAP_PUBLIC_LABEL is'
                       ' not set; wrapping keys with RSA only.'
           END-IF.
       END PROGRAM QPPKE.
