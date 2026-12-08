       IDENTIFICATION DIVISION.
       PROGRAM-ID. QPKDF.
      *----------------------------------------------------------------
      * qubit-proof: SHA-256, HMAC-SHA256 (RFC 2104), HKDF-SHA256
      * (RFC 5869, empty salt) and XOR, for the hybrid key wrap in
      * QPPKE and QPPKD. SHA-256 is computed by ICSF One-Way Hash
      * (CSNBOWH); this program only composes it.
      *   'SHA256'  OUT(1:32) = SHA-256(A)
      *   'HMAC'    OUT(1:32) = HMAC-SHA256(key A (<= 64 bytes), B)
      *   'HKDF'    OUT(1:OUT-LEN) = HKDF-SHA256(ikm A, info B),
      *             OUT-LEN <= 1024
      *   'XOR'     OUT(1:A-LEN) = A XOR B
      * Bytes are handled with FUNCTION ORD and FUNCTION CHAR, so the
      * code works the same in EBCDIC and ASCII.
      * Certified template: do not edit. See helpers/cobol/README.md.
      *----------------------------------------------------------------
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-RULE-COUNT           PIC S9(9) BINARY VALUE 2.
       01  WS-RULES                PIC X(16) VALUE 'SHA-256 ONLY    '.
       01  WS-EXIT-LEN             PIC S9(9) BINARY VALUE 0.
       01  WS-EXIT                 PIC X(4) VALUE SPACES.
       01  WS-CV-LEN               PIC S9(9) BINARY VALUE 128.
       01  WS-CV                   PIC X(128).
       01  WS-H-LEN                PIC S9(9) BINARY.
       01  WS-T-LEN                PIC S9(9) BINARY.
       01  WS-TEXT                 PIC X(16200).
       01  WS-K0                   PIC X(64).
       01  WS-PAD                  PIC X(64).
       01  WS-INNER                PIC X(32).
       01  WS-PRK                  PIC X(32).
       01  WS-T                    PIC X(32).
       01  WS-T-PREV-LEN           PIC S9(9) BINARY.
       01  WS-MSG                  PIC X(1100).
       01  WS-MSG-LEN              PIC S9(9) BINARY.
       01  WS-ZERO32               PIC X(32) VALUE LOW-VALUES.
       01  WS-I                    PIC S9(9) BINARY.
       01  WS-N                    PIC S9(9) BINARY.
       01  WS-DONE                 PIC S9(9) BINARY.
       01  WS-TAKE                 PIC S9(9) BINARY.
       01  WS-COUNTER              PIC S9(9) BINARY.
       01  WS-A                    PIC S9(4) BINARY.
       01  WS-B                    PIC S9(4) BINARY.
       01  WS-AB                   PIC S9(4) BINARY.
       01  WS-BB                   PIC S9(4) BINARY.
       01  WS-R                    PIC S9(4) BINARY.
       01  WS-P                    PIC S9(4) BINARY.
       01  WS-FN2                  PIC X(8).
       01  WS-SUB-A-LEN            PIC S9(9) BINARY.
       01  WS-SUB-B-LEN            PIC S9(9) BINARY.
       01  WS-SUB-OUT-LEN          PIC S9(9) BINARY.
       01  WS-HM-KEY               PIC X(64).
       01  WS-HM-KEY-LEN           PIC S9(9) BINARY.
       01  WS-HM-DATA              PIC X(16000).
       01  WS-HM-DATA-LEN          PIC S9(9) BINARY.
       01  WS-HM-OUT               PIC X(32).
       LINKAGE SECTION.
       01  LK-FUNC                 PIC X(8).
       01  LK-RC                   PIC S9(9) BINARY.
       01  LK-RSN                  PIC S9(9) BINARY.
       01  LK-A-LEN                PIC S9(9) BINARY.
       01  LK-A                    PIC X(16000).
       01  LK-B-LEN                PIC S9(9) BINARY.
       01  LK-B                    PIC X(16000).
       01  LK-OUT-LEN              PIC S9(9) BINARY.
       01  LK-OUT                  PIC X(16000).
       PROCEDURE DIVISION USING LK-FUNC LK-RC LK-RSN LK-A-LEN LK-A
                                LK-B-LEN LK-B LK-OUT-LEN LK-OUT.
       MAIN-PARA.
           MOVE 0 TO LK-RC
           MOVE 0 TO LK-RSN
           EVALUATE LK-FUNC
               WHEN 'SHA256  '
                   IF LK-A-LEN < 0 OR LK-A-LEN > 16000
                       PERFORM BAD-LENGTH
                   ELSE
                       MOVE LK-A-LEN TO WS-T-LEN
                       IF WS-T-LEN > 0
                           MOVE LK-A(1:WS-T-LEN) TO WS-TEXT(1:WS-T-LEN)
                       END-IF
                       PERFORM SHA-TEXT
                       IF LK-RC = 0
                           MOVE WS-INNER TO LK-OUT(1:32)
                       END-IF
                   END-IF
               WHEN 'HMAC    '
                   IF LK-A-LEN < 0 OR LK-A-LEN > 64
                      OR LK-B-LEN < 0 OR LK-B-LEN > 16000
                       PERFORM BAD-LENGTH
                   ELSE
                       MOVE LOW-VALUES TO WS-HM-KEY
                       IF LK-A-LEN > 0
                           MOVE LK-A(1:LK-A-LEN)
                             TO WS-HM-KEY(1:LK-A-LEN)
                       END-IF
                       MOVE LK-B-LEN TO WS-HM-DATA-LEN
                       IF LK-B-LEN > 0
                           MOVE LK-B(1:LK-B-LEN)
                             TO WS-HM-DATA(1:LK-B-LEN)
                       END-IF
                       PERFORM HMAC-SHA256
                       IF LK-RC = 0
                           MOVE WS-HM-OUT TO LK-OUT(1:32)
                       END-IF
                   END-IF
               WHEN 'HKDF    '
                   IF LK-A-LEN < 0 OR LK-A-LEN > 1000
                      OR LK-B-LEN < 0 OR LK-B-LEN > 1000
                      OR LK-OUT-LEN < 1 OR LK-OUT-LEN > 1024
                       PERFORM BAD-LENGTH
                   ELSE
                       PERFORM HKDF-SHA256
                   END-IF
               WHEN 'XOR     '
                   IF LK-A-LEN < 0 OR LK-A-LEN > 16000
                       PERFORM BAD-LENGTH
                   ELSE
                       PERFORM VARYING WS-I FROM 1 BY 1
                               UNTIL WS-I > LK-A-LEN
                           COMPUTE WS-A = FUNCTION ORD(LK-A(WS-I:1)) - 1
                           COMPUTE WS-B = FUNCTION ORD(LK-B(WS-I:1)) - 1
                           PERFORM XOR-BYTE
                           MOVE FUNCTION CHAR(WS-R + 1)
                             TO LK-OUT(WS-I:1)
                       END-PERFORM
                   END-IF
               WHEN OTHER
                   MOVE 8 TO LK-RC
                   MOVE 20819 TO LK-RSN
           END-EVALUATE
           GOBACK.

       BAD-LENGTH.
           MOVE 8 TO LK-RC
           MOVE 72 TO LK-RSN.

      * WS-INNER = SHA-256(WS-TEXT(1:WS-T-LEN)), by ICSF CSNBOWH.
       SHA-TEXT.
           MOVE 32 TO WS-H-LEN
           MOVE LOW-VALUES TO WS-CV
           CALL 'CSNBOWH' USING LK-RC LK-RSN WS-EXIT-LEN WS-EXIT
                                WS-RULE-COUNT WS-RULES
                                WS-T-LEN WS-TEXT WS-CV-LEN WS-CV
                                WS-H-LEN WS-INNER
           IF LK-RC = 0 AND WS-H-LEN NOT = 32
               MOVE 8 TO LK-RC
               MOVE 20819 TO LK-RSN
           END-IF.

      * WS-HM-OUT = HMAC-SHA256(WS-HM-KEY (zero padded to 64),
      *                         WS-HM-DATA(1:WS-HM-DATA-LEN)).
       HMAC-SHA256.
           MOVE WS-HM-KEY TO WS-K0
           PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 64
               COMPUTE WS-A = FUNCTION ORD(WS-K0(WS-I:1)) - 1
               MOVE 54 TO WS-B
               PERFORM XOR-BYTE
               MOVE FUNCTION CHAR(WS-R + 1) TO WS-PAD(WS-I:1)
           END-PERFORM
           MOVE WS-PAD TO WS-TEXT(1:64)
           IF WS-HM-DATA-LEN > 0
               MOVE WS-HM-DATA(1:WS-HM-DATA-LEN)
                 TO WS-TEXT(65:WS-HM-DATA-LEN)
           END-IF
           COMPUTE WS-T-LEN = 64 + WS-HM-DATA-LEN
           PERFORM SHA-TEXT
           IF LK-RC = 0
               PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 64
                   COMPUTE WS-A = FUNCTION ORD(WS-K0(WS-I:1)) - 1
                   MOVE 92 TO WS-B
                   PERFORM XOR-BYTE
                   MOVE FUNCTION CHAR(WS-R + 1) TO WS-PAD(WS-I:1)
               END-PERFORM
               MOVE WS-PAD TO WS-TEXT(1:64)
               MOVE WS-INNER TO WS-TEXT(65:32)
               MOVE 96 TO WS-T-LEN
               PERFORM SHA-TEXT
               MOVE WS-INNER TO WS-HM-OUT
           END-IF.

      * HKDF-SHA256 with an empty salt (HashLen zero bytes).
       HKDF-SHA256.
           MOVE LOW-VALUES TO WS-HM-KEY
           MOVE LK-A-LEN TO WS-HM-DATA-LEN
           IF LK-A-LEN > 0
               MOVE LK-A(1:LK-A-LEN) TO WS-HM-DATA(1:LK-A-LEN)
           END-IF
           PERFORM HMAC-SHA256
           IF LK-RC = 0
               MOVE WS-HM-OUT TO WS-PRK
               MOVE 0 TO WS-DONE
               MOVE 0 TO WS-T-PREV-LEN
               MOVE 0 TO WS-COUNTER
               PERFORM UNTIL WS-DONE >= LK-OUT-LEN OR LK-RC NOT = 0
                   ADD 1 TO WS-COUNTER
                   MOVE LOW-VALUES TO WS-HM-KEY
                   MOVE WS-PRK TO WS-HM-KEY(1:32)
                   MOVE 0 TO WS-HM-DATA-LEN
                   IF WS-T-PREV-LEN > 0
                       MOVE WS-T TO WS-HM-DATA(1:32)
                       MOVE 32 TO WS-HM-DATA-LEN
                   END-IF
                   IF LK-B-LEN > 0
                       MOVE LK-B(1:LK-B-LEN)
                         TO WS-HM-DATA(WS-HM-DATA-LEN + 1:LK-B-LEN)
                       ADD LK-B-LEN TO WS-HM-DATA-LEN
                   END-IF
                   ADD 1 TO WS-HM-DATA-LEN
                   MOVE FUNCTION CHAR(WS-COUNTER + 1)
                     TO WS-HM-DATA(WS-HM-DATA-LEN:1)
                   PERFORM HMAC-SHA256
                   IF LK-RC = 0
                       MOVE WS-HM-OUT TO WS-T
                       MOVE 32 TO WS-T-PREV-LEN
                       COMPUTE WS-TAKE = LK-OUT-LEN - WS-DONE
                       IF WS-TAKE > 32
                           MOVE 32 TO WS-TAKE
                       END-IF
                       MOVE WS-T(1:WS-TAKE)
                         TO LK-OUT(WS-DONE + 1:WS-TAKE)
                       ADD WS-TAKE TO WS-DONE
                   END-IF
               END-PERFORM
           END-IF.

      * WS-R = WS-A XOR WS-B, for byte values 0-255.
       XOR-BYTE.
           MOVE 0 TO WS-R
           MOVE 1 TO WS-P
           PERFORM 8 TIMES
               DIVIDE WS-A BY 2 GIVING WS-A REMAINDER WS-AB
               DIVIDE WS-B BY 2 GIVING WS-B REMAINDER WS-BB
               IF WS-AB NOT = WS-BB
                   ADD WS-P TO WS-R
               END-IF
               MULTIPLY 2 BY WS-P
           END-PERFORM.
       END PROGRAM QPKDF.
