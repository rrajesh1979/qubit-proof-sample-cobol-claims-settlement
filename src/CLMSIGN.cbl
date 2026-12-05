       IDENTIFICATION DIVISION.
       PROGRAM-ID. CLMSIGN.
      *----------------------------------------------------------------
      * Claims settlement, step 2: sign the day's payment file before
      * it goes to the bank. SHA-256 over every record (ICSF One-Way
      * Hash), then an RSA PKCS #1 v1.5 signature with the settlement
      * signing key (ICSF Digital Signature Generate).
      * Output SIGFILE: signature length + signature.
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
       DATA DIVISION.
       FILE SECTION.
       FD  PAY-FILE RECORDING MODE F.
       01  PAY-REC                 PIC X(80).
       FD  SIG-FILE RECORDING MODE F.
       01  SIG-REC.
           05  SIG-REC-LEN         PIC 9(4).
           05  SIG-REC-DATA        PIC X(4096).
       WORKING-STORAGE SECTION.
       01  WS-PAY-STATUS           PIC XX.
       01  WS-SIG-STATUS           PIC XX.
       01  WS-EOF                  PIC X VALUE 'N'.
       01  WS-COUNT                PIC S9(4) BINARY VALUE 0.
       01  WS-RC                   PIC S9(9) BINARY.
       01  WS-RSN                  PIC S9(9) BINARY.
       01  WS-EXIT-LEN             PIC S9(9) BINARY VALUE 0.
       01  WS-EXIT-DATA            PIC X(4) VALUE SPACES.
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
       01  WS-RULE-COUNT           PIC S9(9) BINARY VALUE 2.
       01  WS-RULE-ARRAY           PIC X(16) VALUE 'RSA     PKCS-1.1'.
       01  WS-SIGN-KEY-LEN         PIC S9(9) BINARY VALUE 64.
       01  WS-SIGN-KEY             PIC X(64)
           VALUE 'CLAIMS.SETTLE.SIGN.RSA.PRV'.
       01  WS-SIG-LEN              PIC S9(9) BINARY.
       01  WS-SIG-BITS             PIC S9(9) BINARY.
       01  WS-SIGNATURE            PIC X(4096).
       PROCEDURE DIVISION.
       MAIN-PARA.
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
           IF WS-RC NOT = 0
               DISPLAY 'CLMSIGN: HASH FAILED RC=' WS-RC ' RSN=' WS-RSN
               MOVE 8 TO RETURN-CODE
               STOP RUN
           END-IF

           MOVE LENGTH OF WS-SIGNATURE TO WS-SIG-LEN
           CALL 'QPDSG'   USING WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA
                                WS-RULE-COUNT WS-RULE-ARRAY
                                WS-SIGN-KEY-LEN WS-SIGN-KEY
                                WS-HASH-LEN WS-DIGEST-INFO
                                WS-SIG-LEN WS-SIG-BITS WS-SIGNATURE
           IF WS-RC > 4
               DISPLAY 'CLMSIGN: SIGNING FAILED RC=' WS-RC
                       ' RSN=' WS-RSN
               MOVE 8 TO RETURN-CODE
               STOP RUN
           END-IF

           OPEN OUTPUT SIG-FILE
           MOVE WS-SIG-LEN TO SIG-REC-LEN
           MOVE WS-SIGNATURE TO SIG-REC-DATA
           WRITE SIG-REC
           CLOSE SIG-FILE
           DISPLAY 'CLMSIGN: SIGNED ' WS-COUNT ' RECORDS,'
                   ' SIGNATURE LEN=' SIG-REC-LEN
           MOVE 0 TO RETURN-CODE
           STOP RUN.
       END PROGRAM CLMSIGN.
