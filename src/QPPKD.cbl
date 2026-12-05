       IDENTIFICATION DIVISION.
       PROGRAM-ID. QPPKD.
      *----------------------------------------------------------------
      * qubit-proof wrapper for ICSF PKA Decrypt (RSA key transport).
      * Same parameter list as CSNDPKD: change only the program name.
      *
      * A value that does not start with X'51504B5781', or is 1024
      * bytes or shorter (every RSA value: at most 512 bytes), is
      * passed to CSNDPKD unchanged, always.
      * A hybrid value (see QPPKE) is opened with the caller's RSA key
      * and rules plus the ML-KEM private key labelled
      * PQ_KEY_WRAP_SECRET_LABEL; its HMAC tag must verify.
      * PQ_ICSF_KEM_DECRYPT_RULES: rule array for the ML-KEM call,
      *   default ZERO-PAD.
      * Return code 8 with reason code 20817: hybrid value but no
      * PQ_KEY_WRAP_SECRET_LABEL; 20819: malformed hybrid value;
      * 20820: tag check failed (tampered value or wrong key);
      * 3003: target_keyvalue_length too small (set to the size
      * needed, target not written).
      * Certified template: do not edit. See helpers/cobol/README.md.
      *----------------------------------------------------------------
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-CFG-NAME             PIC X(32).
       01  WS-CFG-VALUE            PIC X(64).
       01  WS-CFG-LEN              PIC S9(9) BINARY.
       01  WS-LABEL                PIC X(64).
       01  WS-LABEL-LEN            PIC S9(9) BINARY.
       01  WS-KEY-LEN              PIC S9(9) BINARY VALUE 64.
       01  WS-RULES-CFG            PIC X(64).
       01  WS-PQ-COUNT             PIC S9(9) BINARY.
       01  WS-PQ-RULES.
           05  WS-PQ-RULE          PIC X(8) OCCURS 8 TIMES.
       01  WS-ZERO                 PIC S9(9) BINARY VALUE 0.
       01  WS-DUMMY                PIC X(64) VALUE SPACES.
       01  WS-I                    PIC S9(9) BINARY.
       01  WS-OK                   PIC X.
       01  WS-HYBRID               PIC X.
       01  WS-RC                   PIC S9(9) BINARY.
       01  WS-RSN                  PIC S9(9) BINARY.
       01  WS-R-LEN                PIC S9(9) BINARY.
       01  WS-R                    PIC X(1024).
       01  WS-C-LEN                PIC S9(9) BINARY.
       01  WS-C                    PIC X(1024).
       01  WS-SS-LEN               PIC S9(9) BINARY.
       01  WS-SS                   PIC X(32).
       01  WS-CT-LEN               PIC S9(9) BINARY.
       01  WS-CT                   PIC X(1600).
       01  WS-V-LEN                PIC S9(9) BINARY.
       01  WS-HEADER               PIC X(5) VALUE X'51504B5781'.
       01  WS-INFO-TAG             PIC X(23) VALUE
           X'71756269742D70726F6F662F6B65792D777261702F7A31'.
       01  WS-POS                  PIC S9(9) BINARY.
       01  WS-PREFIX-LEN           PIC S9(9) BINARY.
       01  WS-BODY-POS             PIC S9(9) BINARY.
       01  WS-U16                  PIC S9(9) BINARY.
       01  WS-FN                   PIC X(8).
       01  WS-A-LEN                PIC S9(9) BINARY.
       01  WS-A                    PIC X(4000).
       01  WS-B-LEN                PIC S9(9) BINARY.
       01  WS-B                    PIC X(4000).
       01  WS-O-LEN                PIC S9(9) BINARY.
       01  WS-O                    PIC X(1100).
       01  WS-OKM                  PIC X(1100).
       01  WS-TH                   PIC X(32).
       01  WS-DIFF                 PIC S9(9) BINARY.
       LINKAGE SECTION.
       01  LK-RC                   PIC S9(9) BINARY.
       01  LK-RSN                  PIC S9(9) BINARY.
       01  LK-EXIT-LEN             PIC S9(9) BINARY.
       01  LK-EXIT                 PIC X(4).
       01  LK-RULE-COUNT           PIC S9(9) BINARY.
       01  LK-RULES                PIC X(64).
       01  LK-ENC-LEN              PIC S9(9) BINARY.
       01  LK-ENC                  PIC X(32000).
       01  LK-SYM-LEN              PIC S9(9) BINARY.
       01  LK-SYM                  PIC X(64).
       01  LK-KEY-LEN              PIC S9(9) BINARY.
       01  LK-KEY                  PIC X(64).
       01  LK-TGT-LEN              PIC S9(9) BINARY.
       01  LK-TGT                  PIC X(1024).
       PROCEDURE DIVISION USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                LK-RULE-COUNT LK-RULES
                                LK-ENC-LEN LK-ENC
                                LK-SYM-LEN LK-SYM
                                LK-KEY-LEN LK-KEY
                                LK-TGT-LEN LK-TGT.
       MAIN-PARA.
           MOVE 'N' TO WS-HYBRID
           IF LK-ENC-LEN > 1024 AND LK-ENC-LEN <= 32000
               IF LK-ENC(1:5) = WS-HEADER
                   MOVE 'Y' TO WS-HYBRID
               END-IF
           END-IF
           IF WS-HYBRID = 'N'
               CALL 'CSNDPKD' USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                    LK-RULE-COUNT LK-RULES
                                    LK-ENC-LEN LK-ENC
                                    LK-SYM-LEN LK-SYM
                                    LK-KEY-LEN LK-KEY
                                    LK-TGT-LEN LK-TGT
           ELSE
               PERFORM HYBRID-UNWRAP
           END-IF
           GOBACK.

       HYBRID-UNWRAP.
           MOVE 'Y' TO WS-OK
           PERFORM READ-CONFIG
           PERFORM PARSE-VALUE
           IF WS-OK = 'Y' AND WS-LABEL-LEN = 0
               MOVE 20817 TO WS-RSN
               PERFORM FAIL
           END-IF
           IF WS-OK = 'Y'
               PERFORM OPEN-PARTS
           END-IF
           IF WS-OK = 'Y'
               PERFORM DERIVE-AND-CHECK
           END-IF
           IF WS-OK = 'Y' AND LK-TGT-LEN < WS-V-LEN
               MOVE WS-V-LEN TO LK-TGT-LEN
               MOVE 3003 TO WS-RSN
               PERFORM FAIL
           END-IF
           IF WS-OK = 'Y'
               MOVE 'XOR     ' TO WS-FN
               MOVE WS-V-LEN TO WS-A-LEN
               MOVE LK-ENC(WS-BODY-POS:WS-V-LEN) TO WS-A(1:WS-V-LEN)
               MOVE WS-V-LEN TO WS-B-LEN
               MOVE WS-OKM(1:WS-V-LEN) TO WS-B(1:WS-V-LEN)
               PERFORM CALL-KDF
           END-IF
           IF WS-OK = 'Y'
               MOVE WS-O(1:WS-V-LEN) TO LK-TGT(1:WS-V-LEN)
               MOVE WS-V-LEN TO LK-TGT-LEN
               MOVE 0 TO LK-RC
               MOVE 0 TO LK-RSN
               MOVE 0 TO RETURN-CODE
           END-IF.

      * header | len C | C | len K | K | len V | body | tag(32)
       PARSE-VALUE.
           MOVE 6 TO WS-POS
           PERFORM GET-U16
           MOVE WS-U16 TO WS-C-LEN
           IF WS-C-LEN < 1 OR WS-C-LEN > 1024
              OR WS-POS + WS-C-LEN + 2 > LK-ENC-LEN
               MOVE 'N' TO WS-OK
           ELSE
               MOVE LK-ENC(WS-POS:WS-C-LEN) TO WS-C(1:WS-C-LEN)
               ADD WS-C-LEN TO WS-POS
               PERFORM GET-U16
               MOVE WS-U16 TO WS-CT-LEN
               IF WS-CT-LEN < 1 OR WS-CT-LEN > 1600
                  OR WS-POS + WS-CT-LEN + 2 > LK-ENC-LEN
                   MOVE 'N' TO WS-OK
               ELSE
                   MOVE LK-ENC(WS-POS:WS-CT-LEN) TO WS-CT(1:WS-CT-LEN)
                   ADD WS-CT-LEN TO WS-POS
                   PERFORM GET-U16
                   MOVE WS-U16 TO WS-V-LEN
                   COMPUTE WS-PREFIX-LEN = WS-POS - 1
                   MOVE WS-POS TO WS-BODY-POS
                   IF WS-V-LEN < 1 OR WS-V-LEN > 512
                      OR WS-PREFIX-LEN + WS-V-LEN + 32
                         NOT = LK-ENC-LEN
                       MOVE 'N' TO WS-OK
                   END-IF
               END-IF
           END-IF
           IF WS-OK = 'N'
               MOVE 'Y' TO WS-OK
               MOVE 20819 TO WS-RSN
               PERFORM FAIL
           END-IF.

      * R with the caller's RSA key and rules, S with the ML-KEM key.
       OPEN-PARTS.
           MOVE 1024 TO WS-R-LEN
           CALL 'CSNDPKD' USING LK-RC LK-RSN LK-EXIT-LEN LK-EXIT
                                LK-RULE-COUNT LK-RULES
                                WS-C-LEN WS-C
                                LK-SYM-LEN LK-SYM
                                LK-KEY-LEN LK-KEY
                                WS-R-LEN WS-R
           EVALUATE TRUE
               WHEN LK-RC > 4
                   MOVE 'N' TO WS-OK
                   MOVE LK-RC TO RETURN-CODE
               WHEN WS-R-LEN NOT = 32
                   MOVE 20820 TO WS-RSN
                   PERFORM FAIL
               WHEN OTHER
                   MOVE 32 TO WS-SS-LEN
                   CALL 'CSNDPKD' USING WS-RC WS-RSN
                                        LK-EXIT-LEN LK-EXIT
                                        WS-PQ-COUNT WS-PQ-RULES
                                        WS-CT-LEN WS-CT
                                        WS-ZERO WS-DUMMY
                                        WS-KEY-LEN WS-LABEL
                                        WS-SS-LEN WS-SS
                   EVALUATE TRUE
                       WHEN WS-RC NOT = 0
                           PERFORM FAIL-WITH-RC
                       WHEN WS-SS-LEN NOT = 32
                           MOVE 20819 TO WS-RSN
                           PERFORM FAIL
                   END-EVALUATE
           END-EVALUATE.

       DERIVE-AND-CHECK.
           MOVE 'SHA256  ' TO WS-FN
           MOVE WS-PREFIX-LEN TO WS-A-LEN
           MOVE LK-ENC(1:WS-PREFIX-LEN) TO WS-A(1:WS-PREFIX-LEN)
           PERFORM CALL-KDF
           IF WS-OK = 'Y'
               MOVE WS-O(1:32) TO WS-TH
               MOVE 'HKDF    ' TO WS-FN
               MOVE 64 TO WS-A-LEN
               MOVE WS-SS TO WS-A(1:32)
               MOVE WS-R(1:32) TO WS-A(33:32)
               MOVE 55 TO WS-B-LEN
               MOVE WS-INFO-TAG TO WS-B(1:23)
               MOVE WS-TH TO WS-B(24:32)
               COMPUTE WS-O-LEN = WS-V-LEN + 32
               PERFORM CALL-KDF
           END-IF
           IF WS-OK = 'Y'
               MOVE WS-O(1:WS-O-LEN) TO WS-OKM(1:WS-O-LEN)
               MOVE 'HMAC    ' TO WS-FN
               MOVE 32 TO WS-A-LEN
               MOVE WS-OKM(WS-V-LEN + 1:32) TO WS-A(1:32)
               COMPUTE WS-B-LEN = WS-PREFIX-LEN + WS-V-LEN
               MOVE LK-ENC(1:WS-B-LEN) TO WS-B(1:WS-B-LEN)
               PERFORM CALL-KDF
           END-IF
           IF WS-OK = 'Y'
               MOVE 0 TO WS-DIFF
               PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 32
                   IF WS-O(WS-I:1)
                      NOT = LK-ENC(WS-B-LEN + WS-I:1)
                       ADD 1 TO WS-DIFF
                   END-IF
               END-PERFORM
               IF WS-DIFF NOT = 0
                   MOVE 20820 TO WS-RSN
                   PERFORM FAIL
               END-IF
           END-IF.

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

       CALL-KDF.
           CALL 'QPKDF' USING WS-FN WS-RC WS-RSN WS-A-LEN WS-A
                              WS-B-LEN WS-B WS-O-LEN WS-O
           IF WS-RC NOT = 0
               PERFORM FAIL-WITH-RC
           END-IF.

       GET-U16.
           COMPUTE WS-U16 =
               (FUNCTION ORD(LK-ENC(WS-POS:1)) - 1) * 256
             + (FUNCTION ORD(LK-ENC(WS-POS + 1:1)) - 1)
           ADD 2 TO WS-POS.

       READ-CONFIG.
           MOVE 'PQ_KEY_WRAP_SECRET_LABEL' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-LABEL WS-LABEL-LEN
           MOVE 'PQ_ICSF_KEM_DECRYPT_RULES' TO WS-CFG-NAME
           CALL 'QPCFG' USING WS-CFG-NAME WS-CFG-VALUE WS-CFG-LEN
           IF WS-CFG-LEN = 0
               MOVE 'ZERO-PAD' TO WS-CFG-VALUE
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
       END PROGRAM QPPKD.
