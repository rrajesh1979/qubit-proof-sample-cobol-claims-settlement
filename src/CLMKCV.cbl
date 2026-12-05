       IDENTIFICATION DIVISION.
       PROGRAM-ID. CLMKCV.
      *----------------------------------------------------------------
      * Key check value: first 3 bytes of SHA-256 of a 32-byte key, in
      * hex, so operators can compare keys without seeing them.
      *----------------------------------------------------------------
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-RC                   PIC S9(9) BINARY.
       01  WS-RSN                  PIC S9(9) BINARY.
       01  WS-EXIT-LEN             PIC S9(9) BINARY VALUE 0.
       01  WS-EXIT-DATA            PIC X(4) VALUE SPACES.
       01  WS-RULE-COUNT           PIC S9(9) BINARY VALUE 2.
       01  WS-RULE-ARRAY           PIC X(16) VALUE 'SHA-256 ONLY    '.
       01  WS-TEXT-LEN             PIC S9(9) BINARY VALUE 32.
       01  WS-CHAIN-LEN            PIC S9(9) BINARY VALUE 128.
       01  WS-CHAIN                PIC X(128).
       01  WS-HASH-LEN             PIC S9(9) BINARY VALUE 32.
       01  WS-HASH                 PIC X(32).
       01  WS-HEX-DIGITS           PIC X(16) VALUE '0123456789ABCDEF'.
       01  WS-I                    PIC S9(4) BINARY.
       01  WS-BYTE                 PIC S9(4) BINARY.
       01  WS-HI                   PIC S9(4) BINARY.
       01  WS-LO                   PIC S9(4) BINARY.
       LINKAGE SECTION.
       01  LK-KEY                  PIC X(32).
       01  LK-KCV                  PIC X(6).
       PROCEDURE DIVISION USING LK-KEY LK-KCV.
       MAIN-PARA.
           MOVE 32 TO WS-HASH-LEN
           CALL 'CSNBOWH' USING WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA
                                WS-RULE-COUNT WS-RULE-ARRAY
                                WS-TEXT-LEN LK-KEY
                                WS-CHAIN-LEN WS-CHAIN
                                WS-HASH-LEN WS-HASH
           MOVE 'ERROR ' TO LK-KCV
           IF WS-RC = 0
               PERFORM VARYING WS-I FROM 1 BY 1 UNTIL WS-I > 3
                   COMPUTE WS-BYTE = FUNCTION ORD(WS-HASH(WS-I:1)) - 1
                   DIVIDE WS-BYTE BY 16 GIVING WS-HI REMAINDER WS-LO
                   MOVE WS-HEX-DIGITS(WS-HI + 1:1)
                     TO LK-KCV(WS-I * 2 - 1:1)
                   MOVE WS-HEX-DIGITS(WS-LO + 1:1)
                     TO LK-KCV(WS-I * 2:1)
               END-PERFORM
           END-IF
           GOBACK.
       END PROGRAM CLMKCV.
