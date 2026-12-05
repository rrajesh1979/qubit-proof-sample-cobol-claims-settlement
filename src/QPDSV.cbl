       IDENTIFICATION DIVISION.
       PROGRAM-ID. QPDSV.
      *----------------------------------------------------------------
      * qubit-proof wrapper for ICSF Digital Signature Verify.
      * Same parameter list as CSNDDSV: change only the program name.
      *
      * A signature that does not start with X'5150534781', or is 1024
      * bytes or shorter (every RSA or ECDSA signature), is passed to
      * CSNDDSV unchanged, unless
      * PQ_SIGN_ACCEPT_LEGACY=false, which rejects it with return code
      * 4, reason code 429 (signature not verified).
      * A hybrid signature (see QPDSG) verifies only if the classical
      * part verifies with the caller's key and the ML-DSA part
      * verifies with the key labelled PQ_SIGN_PUBLIC_LABEL over
      * "qubit-proof/sign/z1" | 2-byte hash length | hash field |
      * classical part (see QPDSG), so an ML-DSA part made alongside
      * one classical signature fails next to any other. Without
      * that label only the classical part is checked, which is
      * allowed while legacy signatures are accepted.
      * PQ_ICSF_SIGN_RULES: rule array for the ML-DSA call, default
      *   CRDL-DSA MESSAGE CRDLHASH.
      * Certified template: do not edit. See helpers/cobol/README.md.
      *----------------------------------------------------------------
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-WARNED               PIC X VALUE 'N'.
       01  WS-CFG-NAME             PIC X(32).
       01  WS-CFG-VALUE            PIC X(64).
       01  WS-CFG-LEN              PIC S9(9) BINARY.
       01  WS-STRICT               PIC X.
       01  WS-LABEL                PIC X(64).
       01  WS-LABEL-LEN            PIC S9(9) BINARY.
       01  WS-KEY-LEN              PIC S9(9) BINARY VALUE 64.
       01  WS-RULES-CFG            PIC X(64).
       01  WS-PQ-COUNT             PIC S9(9) BINARY.
       01  WS-PQ-RULES.
           05  WS-PQ-RULE          PIC X(8) OCCURS 8 TIMES.
       01  WS-I                    PIC S9(9) BINARY.
       01  WS-PQ-RC                PIC S9(9) BINARY.
       01  WS-PQ-RSN               PIC S9(9) BINARY.
       01  WS-CL-LEN               PIC S9(9) BINARY.
       01  WS-CL-SIG               PIC X(5000).
       01  WS-PQ-LEN               PIC S9(9) BINARY.
       01  WS-PQ-SIG               PIC X(5000).
       01  WS-HEADER               PIC X(5) VALUE X'5150534781'.
       01  WS-HYBRID               PIC X.
       01  WS-SIGN-TAG             PIC X(19) VALUE
           X'71756269742D70726F6F662F7369676E2F7A31'.
       01  WS-MSG-LEN              PIC S9(9) BINARY.
       01  WS-MSG                  PIC X(5000).
       01  WS-HI                   PIC S9(9) BINARY.
       01  WS-LO                   PIC S9(9) BINARY.
       LINKAGE SECTION.
       01  LK-RC                   PIC S9(9) BINARY.
       01  LK-RSN                  PIC S9(9) BINARY.
       01  LK-EXIT-LEN             PIC S9(9) BINARY.
       01  LK-EXIT                 PIC X(4).
       01  LK-RULE-COUNT           PIC S9(9) BINARY.
       01  LK-RULES                PIC X(64).
       01  LK-KEY-LEN              PIC S9(9) BINARY.
       01  LK-KEY                  PIC X(64).
       01  LK-HASH-LEN             PIC S9(9) BINARY.
       01  LK-HASH                 PIC X(5000).
       01  LK-SIG-LEN              PIC S9(9) BINARY.
       01  LK-SIG                  PIC X(32000).
       PROCEDURE DIVISION USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                LK-RULE-COUNT LK-RULES
                                LK-KEY-LEN LK-KEY
                                LK-HASH-LEN LK-HASH
                                LK-SIG-LEN LK-SIG.
       MAIN-PARA.
           PERFORM READ-CONFIG
           MOVE 'N' TO WS-HYBRID
           IF LK-SIG-LEN > 1024 AND LK-SIG-LEN <= 32000
               IF LK-SIG(1:5) = WS-HEADER
                   MOVE 'Y' TO WS-HYBRID
               END-IF
           END-IF
           EVALUATE TRUE
               WHEN WS-HYBRID = 'Y'
                   PERFORM HYBRID-VERIFY
               WHEN WS-STRICT = 'Y'
                   PERFORM NOT-VERIFIED
               WHEN OTHER
                   CALL 'CSNDDSV' USING LK-RC LK-RSN
                                        LK-EXIT-LEN LK-EXIT
                                        LK-RULE-COUNT LK-RULES
                                        LK-KEY-LEN LK-KEY
                                        LK-HASH-LEN LK-HASH
                                        LK-SIG-LEN LK-SIG
           END-EVALUATE
           GOBACK.

       HYBRID-VERIFY.
           COMPUTE WS-CL-LEN =
               (FUNCTION ORD(LK-SIG(6:1)) - 1) * 256
             + (FUNCTION ORD(LK-SIG(7:1)) - 1)
           COMPUTE WS-PQ-LEN = LK-SIG-LEN - 7 - WS-CL-LEN
           IF WS-CL-LEN < 1 OR WS-CL-LEN > 512
              OR WS-PQ-LEN < 1 OR WS-PQ-LEN > 5000
              OR LK-HASH-LEN < 1 OR LK-HASH-LEN > 4400
               PERFORM NOT-VERIFIED
           ELSE
               MOVE LK-SIG(8:WS-CL-LEN) TO WS-CL-SIG(1:WS-CL-LEN)
               MOVE LK-SIG(8 + WS-CL-LEN:WS-PQ-LEN)
                 TO WS-PQ-SIG(1:WS-PQ-LEN)
               CALL 'CSNDDSV' USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                    LK-RULE-COUNT LK-RULES
                                    LK-KEY-LEN LK-KEY
                                    LK-HASH-LEN LK-HASH
                                    WS-CL-LEN WS-CL-SIG
               EVALUATE TRUE
                   WHEN LK-RC NOT = 0
                       CONTINUE
                   WHEN WS-LABEL-LEN = 0 AND WS-STRICT = 'Y'
                       PERFORM NOT-VERIFIED
                   WHEN WS-LABEL-LEN = 0
                       PERFORM WARN-ONCE
                   WHEN OTHER
                       PERFORM BUILD-PQ-MESSAGE
                       CALL 'CSNDDSV' USING WS-PQ-RC WS-PQ-RSN
                                            LK-EXIT-LEN LK-EXIT
                                            WS-PQ-COUNT WS-PQ-RULES
                                            WS-KEY-LEN WS-LABEL
                                            WS-MSG-LEN WS-MSG
                                            WS-PQ-LEN WS-PQ-SIG
                       IF WS-PQ-RC NOT = 0
                           MOVE WS-PQ-RC TO LK-RC
                           MOVE WS-PQ-RSN TO LK-RSN
                       END-IF
               END-EVALUATE
               MOVE LK-RC TO RETURN-CODE
           END-IF.

      * tag | 2-byte hash length | hash | classical signature
       BUILD-PQ-MESSAGE.
           MOVE WS-SIGN-TAG TO WS-MSG(1:19)
           DIVIDE LK-HASH-LEN BY 256 GIVING WS-HI REMAINDER WS-LO
           MOVE FUNCTION CHAR(WS-HI + 1) TO WS-MSG(20:1)
           MOVE FUNCTION CHAR(WS-LO + 1) TO WS-MSG(21:1)
           MOVE LK-HASH(1:LK-HASH-LEN) TO WS-MSG(22:LK-HASH-LEN)
           MOVE WS-CL-SIG(1:WS-CL-LEN)
             TO WS-MSG(22 + LK-HASH-LEN:WS-CL-LEN)
           COMPUTE WS-MSG-LEN = 21 + LK-HASH-LEN + WS-CL-LEN.

       NOT-VERIFIED.
           MOVE 4 TO LK-RC
           MOVE 429 TO LK-RSN
           MOVE 4 TO RETURN-CODE.

       READ-CONFIG.
           MOVE 'PQ_SIGN_ACCEPT_LEGACY' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-CFG-VALUE WS-CFG-LEN
           MOVE 'N' TO WS-STRICT
           IF FUNCTION LOWER-CASE(WS-CFG-VALUE) = 'false'
               MOVE 'Y' TO WS-STRICT
           END-IF
           MOVE 'PQ_SIGN_PUBLIC_LABEL' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-LABEL WS-LABEL-LEN
           MOVE 'PQ_ICSF_SIGN_RULES' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-CFG-VALUE WS-CFG-LEN
           IF WS-CFG-LEN = 0
               MOVE 'CRDL-DSA MESSAGE CRDLHASH' TO WS-CFG-VALUE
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
               DISPLAY 'qubit-proof QPDSV: PQ_SIGN_PUBLIC_LABEL is not'
                       ' set; only the classical part of hybrid'
                       ' signatures is checked.'
           END-IF.
       END PROGRAM QPDSV.
