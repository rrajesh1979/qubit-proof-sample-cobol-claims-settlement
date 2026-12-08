       IDENTIFICATION DIVISION.
       PROGRAM-ID. QPDSG.
      *----------------------------------------------------------------
      * qubit-proof wrapper for ICSF Digital Signature Generate.
      * Same parameter list as CSNDDSG: change only the program name.
      *
      * PQ_SIGN_SECRET_LABEL not set: calls CSNDDSG with the caller's
      *   parameters, nothing else (merging changes nothing).
      * PQ_SIGN_SECRET_LABEL set (PKDS label of an ML-DSA private
      *   key): also signs the same input with ML-DSA through ICSF and
      *   returns a hybrid signature:
      *     X'5150534781' ("QPSG" in ASCII, version X'81')
      *     | 2-byte big-endian length of the classical signature
      *     | classical signature (unchanged) | ML-DSA signature
      *   The ML-DSA part signs "qubit-proof/sign/z1" (ASCII)
      *   | 2-byte length of the hash field | hash field | classical
      *   signature, so it is bound to the classical signature and the
      *   key that made it.
      * PQ_SIGN_MODE=classical: CSNDDSG only (rollback).
      * PQ_SIGN_MODE=hybrid: hybrid required, fails without the label.
      * PQ_ICSF_SIGN_RULES: rule array for the ML-DSA call, default
      *   CRDL-DSA MESSAGE CRDLHASH.
      * A hash field longer than 4400 bytes can't be made hybrid: the
      * call stays classical, or fails with 8/20818 when
      * PQ_SIGN_MODE=hybrid.
      * If signature_field_length is too small for the hybrid
      * signature: return code 8, reason code 3003, the length is set
      * to the size needed and the signature field is not written.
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
       01  WS-I                    PIC S9(9) BINARY.
       01  WS-PQ-RC                PIC S9(9) BINARY.
       01  WS-PQ-RSN               PIC S9(9) BINARY.
       01  WS-CL-LEN               PIC S9(9) BINARY.
       01  WS-CL-BITS              PIC S9(9) BINARY.
       01  WS-CL-SIG               PIC X(5000).
       01  WS-PQ-LEN               PIC S9(9) BINARY.
       01  WS-PQ-BITS              PIC S9(9) BINARY.
       01  WS-PQ-SIG               PIC X(5000).
       01  WS-NEED                 PIC S9(9) BINARY.
       01  WS-HEADER               PIC X(5) VALUE X'5150534781'.
       01  WS-HI                   PIC S9(9) BINARY.
       01  WS-LO                   PIC S9(9) BINARY.
       01  WS-ALREADY-PQ           PIC X.
       01  WS-SIGN-TAG             PIC X(19) VALUE
           X'71756269742D70726F6F662F7369676E2F7A31'.
       01  WS-MSG-LEN              PIC S9(9) BINARY.
       01  WS-MSG                  PIC X(5000).
       LINKAGE SECTION.
       01  LK-RC                   PIC S9(9) BINARY.
       01  LK-RSN                  PIC S9(9) BINARY.
       01  LK-EXIT-LEN             PIC S9(9) BINARY.
       01  LK-EXIT                 PIC X(4).
       01  LK-RULE-COUNT           PIC S9(9) BINARY.
       01  LK-RULES.
           05  LK-RULE             PIC X(8) OCCURS 8 TIMES.
       01  LK-KEY-LEN              PIC S9(9) BINARY.
       01  LK-KEY                  PIC X(64).
       01  LK-HASH-LEN             PIC S9(9) BINARY.
       01  LK-HASH                 PIC X(5000).
       01  LK-SIG-LEN              PIC S9(9) BINARY.
       01  LK-SIG-BITS             PIC S9(9) BINARY.
       01  LK-SIG                  PIC X(32000).
       PROCEDURE DIVISION USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                LK-RULE-COUNT LK-RULES
                                LK-KEY-LEN LK-KEY
                                LK-HASH-LEN LK-HASH
                                LK-SIG-LEN LK-SIG-BITS LK-SIG.
       MAIN-PARA.
           PERFORM READ-CONFIG
           MOVE 'N' TO WS-ALREADY-PQ
           IF LK-RULE-COUNT >= 1 AND LK-RULE-COUNT <= 8
               PERFORM VARYING WS-I FROM 1 BY 1
                       UNTIL WS-I > LK-RULE-COUNT
                   IF LK-RULE(WS-I) = 'CRDL-DSA'
                       MOVE 'Y' TO WS-ALREADY-PQ
                   END-IF
               END-PERFORM
           END-IF
           EVALUATE TRUE
               WHEN WS-MODE = 'classical'
                   PERFORM CLASSICAL-ONLY
               WHEN WS-LABEL-LEN = 0 AND WS-MODE = 'hybrid'
                   MOVE 8 TO LK-RC
                   MOVE 20817 TO LK-RSN
                   MOVE 8 TO RETURN-CODE
               WHEN WS-LABEL-LEN = 0
                   PERFORM WARN-ONCE
                   PERFORM CLASSICAL-ONLY
               WHEN WS-ALREADY-PQ = 'Y'
                   PERFORM CLASSICAL-ONLY
               WHEN (LK-HASH-LEN < 1 OR LK-HASH-LEN > 4400)
                AND WS-MODE = 'hybrid'
                   MOVE 8 TO LK-RC
                   MOVE 20818 TO LK-RSN
                   MOVE 8 TO RETURN-CODE
               WHEN LK-HASH-LEN < 1 OR LK-HASH-LEN > 4400
                   PERFORM CLASSICAL-ONLY
               WHEN OTHER
                   PERFORM HYBRID-SIGN
           END-EVALUATE
           GOBACK.

       CLASSICAL-ONLY.
           CALL 'CSNDDSG' USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                LK-RULE-COUNT LK-RULES
                                LK-KEY-LEN LK-KEY
                                LK-HASH-LEN LK-HASH
                                LK-SIG-LEN LK-SIG-BITS LK-SIG.

       HYBRID-SIGN.
           MOVE 5000 TO WS-CL-LEN
           MOVE 0 TO WS-CL-BITS
           CALL 'CSNDDSG' USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                LK-RULE-COUNT LK-RULES
                                LK-KEY-LEN LK-KEY
                                LK-HASH-LEN LK-HASH
                                WS-CL-LEN WS-CL-BITS WS-CL-SIG
           IF LK-RC > 4 OR WS-CL-LEN < 1 OR WS-CL-LEN > 512
               IF LK-RC <= 4
                   MOVE 8 TO LK-RC
                   MOVE 20819 TO LK-RSN
               END-IF
               MOVE LK-RC TO RETURN-CODE
           ELSE
               PERFORM BUILD-PQ-MESSAGE
               MOVE 5000 TO WS-PQ-LEN
               MOVE 0 TO WS-PQ-BITS
               CALL 'CSNDDSG' USING WS-PQ-RC WS-PQ-RSN
                                    LK-EXIT-LEN LK-EXIT
                                    WS-PQ-COUNT WS-PQ-RULES
                                    WS-KEY-LEN WS-LABEL
                                    WS-MSG-LEN WS-MSG
                                    WS-PQ-LEN WS-PQ-BITS WS-PQ-SIG
               COMPUTE WS-NEED = 7 + WS-CL-LEN + WS-PQ-LEN
               EVALUATE TRUE
                   WHEN WS-PQ-RC NOT = 0
                       MOVE WS-PQ-RC TO LK-RC
                       MOVE WS-PQ-RSN TO LK-RSN
                   WHEN WS-PQ-LEN < 1 OR WS-PQ-LEN > 5000
                       MOVE 8 TO LK-RC
                       MOVE 20819 TO LK-RSN
                   WHEN LK-SIG-LEN < WS-NEED
                       MOVE WS-NEED TO LK-SIG-LEN
                       MOVE 8 TO LK-RC
                       MOVE 3003 TO LK-RSN
                   WHEN OTHER
                       MOVE WS-HEADER TO LK-SIG(1:5)
                       DIVIDE WS-CL-LEN BY 256 GIVING WS-HI
                           REMAINDER WS-LO
                       MOVE FUNCTION CHAR(WS-HI + 1) TO LK-SIG(6:1)
                       MOVE FUNCTION CHAR(WS-LO + 1) TO LK-SIG(7:1)
                       MOVE WS-CL-SIG(1:WS-CL-LEN)
                         TO LK-SIG(8:WS-CL-LEN)
                       MOVE WS-PQ-SIG(1:WS-PQ-LEN)
                         TO LK-SIG(8 + WS-CL-LEN:WS-PQ-LEN)
                       MOVE WS-NEED TO LK-SIG-LEN
                       COMPUTE LK-SIG-BITS = WS-NEED * 8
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

       READ-CONFIG.
           MOVE 'PQ_SIGN_MODE' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-CFG-VALUE WS-CFG-LEN
           MOVE FUNCTION LOWER-CASE(WS-CFG-VALUE) TO WS-MODE
           MOVE 'PQ_SIGN_SECRET_LABEL' TO WS-CFG-NAME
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
               DISPLAY 'qubit-proof QPDSG: PQ_SIGN_SECRET_LABEL is not'
                       ' set; signing with the classical algorithm'
                       ' only.'
           END-IF.
       END PROGRAM QPDSG.
