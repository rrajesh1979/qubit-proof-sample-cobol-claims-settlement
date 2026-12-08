       IDENTIFICATION DIVISION.
       PROGRAM-ID. CLMRECV.
      *----------------------------------------------------------------
      * Bank side of claims settlement: unwrap the file key with the
      * bank's RSA private key (ICSF PKA Decrypt) and verify the
      * payment file signature with the insurer's public key (ICSF
      * Digital Signature Verify). Return code 0 when both succeed.
      *----------------------------------------------------------------
       ENVIRONMENT DIVISION.
       INPUT-OUTPUT SECTION.
       FILE-CONTROL.
           SELECT PAY-FILE ASSIGN TO PAYFILE
               ORGANIZATION IS SEQUENTIAL
               FILE STATUS IS WS-PAY-STATUS.
           SELECT SIG-FILE ASSIGN TO SIGFILE
               ORGANIZATION IS SEQUENTIAL
               FILE STATUS IS WS-SIG-STATUS.
           SELECT KEY-FILE ASSIGN TO KEYFILE
               ORGANIZATION IS SEQUENTIAL
               FILE STATUS IS WS-KEY-STATUS.
       DATA DIVISION.
       FILE SECTION.
       FD  PAY-FILE RECORDING MODE F.
       01  PAY-REC                 PIC X(80).
       FD  SIG-FILE RECORDING MODE F.
       01  SIG-REC.
           05  SIG-REC-LEN         PIC 9(4).
           05  SIG-REC-DATA        PIC X(4096).
       FD  KEY-FILE RECORDING MODE F.
       01  KEY-REC.
           05  KEY-REC-LEN         PIC 9(4).
           05  KEY-REC-DATA        PIC X(2560).
       WORKING-STORAGE SECTION.
       01  WS-PAY-STATUS           PIC XX.
       01  WS-SIG-STATUS           PIC XX.
       01  WS-KEY-STATUS           PIC XX.
       01  WS-EOF                  PIC X VALUE 'N'.
       01  WS-COUNT                PIC S9(4) BINARY VALUE 0.
       01  WS-RC                   PIC S9(9) BINARY.
       01  WS-RSN                  PIC S9(9) BINARY.
       01  WS-EXIT-LEN             PIC S9(9) BINARY VALUE 0.
       01  WS-EXIT-DATA            PIC X(4) VALUE SPACES.
       01  WS-PKD-COUNT            PIC S9(9) BINARY VALUE 2.
       01  WS-PKD-RULES            PIC X(16) VALUE 'PKCSOAEPSHA-256 '.
       01  WS-WRAPPED-LEN          PIC S9(9) BINARY.
       01  WS-WRAPPED-KEY          PIC X(2560).
       01  WS-NO-SYM-LEN           PIC S9(9) BINARY VALUE 0.
       01  WS-NO-SYM               PIC X(64) VALUE SPACES.
       01  WS-BANK-KEY-LEN         PIC S9(9) BINARY VALUE 64.
       01  WS-BANK-KEY             PIC X(64)
           VALUE 'BANK.SETTLE.KEK.RSA.PRV'.
       01  WS-FILE-KEY-LEN         PIC S9(9) BINARY.
       01  WS-FILE-KEY             PIC X(32).
       01  WS-KCV                  PIC X(6).
       01  WS-OWH-COUNT            PIC S9(9) BINARY VALUE 2.
       01  WS-OWH-RULES            PIC X(16) VALUE 'SHA-256 ONLY    '.
       01  WS-TEXT-LEN             PIC S9(9) BINARY VALUE 0.
       01  WS-TEXT                 PIC X(8000).
       01  WS-CHAIN-LEN            PIC S9(9) BINARY VALUE 128.
       01  WS-CHAIN                PIC X(128).
       01  WS-DIGEST-LEN           PIC S9(9) BINARY VALUE 32.
       01  WS-DIGEST-INFO.
           05  WS-DI-PREFIX        PIC X(19)
               VALUE X'3031300D060960864801650304020105000420'.
           05  WS-DIGEST           PIC X(32).
       01  WS-HASH-LEN             PIC S9(9) BINARY VALUE 51.
       01  WS-DSV-COUNT            PIC S9(9) BINARY VALUE 2.
       01  WS-DSV-RULES            PIC X(16) VALUE 'RSA     PKCS-1.1'.
       01  WS-VERIFY-KEY-LEN       PIC S9(9) BINARY VALUE 64.
       01  WS-VERIFY-KEY           PIC X(64)
           VALUE 'CLAIMS.SETTLE.SIGN.RSA.PUB'.
       01  WS-SIG-LEN              PIC S9(9) BINARY.
       01  WS-SIGNATURE            PIC X(4096).
       PROCEDURE DIVISION.
       MAIN-PARA.
           OPEN INPUT KEY-FILE
           READ KEY-FILE
           CLOSE KEY-FILE
           MOVE KEY-REC-LEN TO WS-WRAPPED-LEN
           MOVE KEY-REC-DATA TO WS-WRAPPED-KEY
           MOVE LENGTH OF WS-FILE-KEY TO WS-FILE-KEY-LEN
           CALL 'QPPKD'   USING WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA
                                WS-PKD-COUNT WS-PKD-RULES
                                WS-WRAPPED-LEN WS-WRAPPED-KEY
                                WS-NO-SYM-LEN WS-NO-SYM
                                WS-BANK-KEY-LEN WS-BANK-KEY
                                WS-FILE-KEY-LEN WS-FILE-KEY
           IF WS-RC > 4
               DISPLAY 'CLMRECV: KEY UNWRAP FAILED RC=' WS-RC
                       ' RSN=' WS-RSN
               MOVE 8 TO RETURN-CODE
               STOP RUN
           END-IF
           CALL 'CLMKCV' USING WS-FILE-KEY WS-KCV
           DISPLAY 'CLMRECV: FILE KEY KCV=' WS-KCV

           OPEN INPUT PAY-FILE
           PERFORM UNTIL WS-EOF = 'Y'
               READ PAY-FILE
                   AT END
                       MOVE 'Y' TO WS-EOF
                   NOT AT END
                       IF WS-COUNT < 100
                           ADD 1 TO WS-COUNT
                           MOVE PAY-REC TO WS-TEXT(WS-TEXT-LEN + 1:80)
                           ADD 80 TO WS-TEXT-LEN
                       END-IF
               END-READ
           END-PERFORM
           CLOSE PAY-FILE
           CALL 'CSNBOWH' USING WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA
                                WS-OWH-COUNT WS-OWH-RULES
                                WS-TEXT-LEN WS-TEXT
                                WS-CHAIN-LEN WS-CHAIN
                                WS-DIGEST-LEN WS-DIGEST

           OPEN INPUT SIG-FILE
           READ SIG-FILE
           CLOSE SIG-FILE
           MOVE SIG-REC-LEN TO WS-SIG-LEN
           MOVE SIG-REC-DATA TO WS-SIGNATURE
           CALL 'QPDSV'   USING WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA
                                WS-DSV-COUNT WS-DSV-RULES
                                WS-VERIFY-KEY-LEN WS-VERIFY-KEY
                                WS-HASH-LEN WS-DIGEST-INFO
                                WS-SIG-LEN WS-SIGNATURE
           IF WS-RC = 0
               DISPLAY 'CLMRECV: SIGNATURE VERIFIED, ' WS-COUNT
                       ' RECORDS'
               MOVE 0 TO RETURN-CODE
           ELSE
               DISPLAY 'CLMRECV: SIGNATURE REJECTED RC=' WS-RC
                       ' RSN=' WS-RSN
               MOVE 8 TO RETURN-CODE
           END-IF
           STOP RUN.
       END PROGRAM CLMRECV.
