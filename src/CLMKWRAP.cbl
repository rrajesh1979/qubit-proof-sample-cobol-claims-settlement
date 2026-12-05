       IDENTIFICATION DIVISION.
       PROGRAM-ID. CLMKWRAP.
      *----------------------------------------------------------------
      * Claims settlement, step 1: generate today's AES-256 file key
      * and wrap it for the bank with the bank's RSA public key
      * (ICSF PKA Encrypt, PKCS #1 OAEP with SHA-256).
      * Output KEYFILE: wrapped key length + wrapped key.
      *----------------------------------------------------------------
       ENVIRONMENT DIVISION.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
           SELECT KEY-FILE ASSIGN TO KEYFILE
               ORGANIZATION IS SEQUENTIAL
               FILE STATUS IS WS-KEY-STATUS.
       DATA DIVISION.
       FILE SECTION.
       FD  KEY-FILE RECORDING MODE F.
       01  KEY-REC.
           05  KEY-REC-LEN         PIC 9(4).
           05  KEY-REC-DATA        PIC X(2560).
       WORKING-STORAGE SECTION.
       01  WS-KEY-STATUS           PIC XX.
       01  WS-RC                   PIC S9(9) BINARY.
       01  WS-RSN                  PIC S9(9) BINARY.
       01  WS-EXIT-LEN             PIC S9(9) BINARY VALUE 0.
       01  WS-EXIT-DATA            PIC X(4) VALUE SPACES.
       01  WS-RNG-COUNT            PIC S9(9) BINARY VALUE 1.
       01  WS-RNG-RULE             PIC X(8) VALUE 'RANDOM  '.
       01  WS-NO-KEK-LEN           PIC S9(9) BINARY VALUE 0.
       01  WS-NO-KEK               PIC X(64) VALUE SPACES.
       01  WS-RULE-COUNT           PIC S9(9) BINARY VALUE 2.
       01  WS-RULE-ARRAY           PIC X(16) VALUE 'PKCSOAEPSHA-256 '.
       01  WS-FILE-KEY-LEN         PIC S9(9) BINARY VALUE 32.
       01  WS-FILE-KEY             PIC X(32).
       01  WS-SYM-KEY-LEN          PIC S9(9) BINARY VALUE 0.
       01  WS-SYM-KEY              PIC X(64) VALUE SPACES.
       01  WS-BANK-KEY-LEN         PIC S9(9) BINARY VALUE 64.
       01  WS-BANK-KEY             PIC X(64)
           VALUE 'BANK.SETTLE.KEK.RSA.PUB'.
       01  WS-WRAPPED-LEN          PIC S9(9) BINARY.
       01  WS-WRAPPED-KEY          PIC X(2560).
       01  WS-KCV                  PIC X(6).
       PROCEDURE DIVISION.
       MAIN-PARA.
           MOVE 32 TO WS-FILE-KEY-LEN
           CALL 'CSNBRNGL' USING WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA
                                 WS-RNG-COUNT WS-RNG-RULE
                                 WS-NO-KEK-LEN WS-NO-KEK
                                 WS-FILE-KEY-LEN WS-FILE-KEY
           IF WS-RC NOT = 0
               DISPLAY 'CLMKWRAP: CSNBRNGL FAILED RC=' WS-RC
                       ' RSN=' WS-RSN
               MOVE 8 TO RETURN-CODE
               STOP RUN
           END-IF

           MOVE LENGTH OF WS-WRAPPED-KEY TO WS-WRAPPED-LEN
           CALL 'CSNDPKE' USING WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA
                                WS-RULE-COUNT WS-RULE-ARRAY
                                WS-FILE-KEY-LEN WS-FILE-KEY
                                WS-SYM-KEY-LEN WS-SYM-KEY
                                WS-BANK-KEY-LEN WS-BANK-KEY
                                WS-WRAPPED-LEN WS-WRAPPED-KEY
           IF WS-RC > 4
               DISPLAY 'CLMKWRAP: KEY WRAP FAILED RC=' WS-RC
                       ' RSN=' WS-RSN
               MOVE 8 TO RETURN-CODE
               STOP RUN
           END-IF

           OPEN OUTPUT KEY-FILE
           MOVE WS-WRAPPED-LEN TO KEY-REC-LEN
           MOVE WS-WRAPPED-KEY TO KEY-REC-DATA
           WRITE KEY-REC
           CLOSE KEY-FILE

           CALL 'CLMKCV' USING WS-FILE-KEY WS-KCV
           DISPLAY 'CLMKWRAP: FILE KEY KCV=' WS-KCV
                   ' WRAPPED LEN=' KEY-REC-LEN
           MOVE 0 TO RETURN-CODE
           STOP RUN.
       END PROGRAM CLMKWRAP.
