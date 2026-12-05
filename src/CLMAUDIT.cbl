       IDENTIFICATION DIVISION.
       PROGRAM-ID. CLMAUDIT.
      *----------------------------------------------------------------
      * Monthly audit: re-verifies archived payment file signatures.
      * The ICSF service name is held in a data item and called
      * dynamically, so the audit job can be pointed at another
      * service by changing one field.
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
       01  WS-ICSF-VERIFY          PIC X(8) VALUE 'CSNDDSV'.
       01  WS-ICSF-HASH            PIC X(8) VALUE 'CSNBOWH'.
       01  WS-PAY-STATUS           PIC XX.
       01  WS-SIG-STATUS           PIC XX.
       01  WS-EOF                  PIC X VALUE 'N'.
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
       01  WS-DSV-COUNT            PIC S9(9) BINARY VALUE 2.
       01  WS-DSV-RULES            PIC X(16) VALUE 'RSA     PKCS-1.1'.
       01  WS-VERIFY-KEY-LEN       PIC S9(9) BINARY VALUE 64.
       01  WS-VERIFY-KEY           PIC X(64)
           VALUE 'CLAIMS.SETTLE.SIGN.RSA.PUB'.
       01  WS-SIG-LEN              PIC S9(9) BINARY.
       01  WS-SIGNATURE            PIC X(4096).
       PROCEDURE DIVISION.
       MAIN-PARA.
           OPEN INPUT PAY-FILE
           PERFORM UNTIL WS-EOF = 'Y'
               READ PAY-FILE
                   AT END
                       MOVE 'Y' TO WS-EOF
                   NOT AT END
                       IF WS-TEXT-LEN < 8000
                           MOVE PAY-REC TO WS-TEXT(WS-TEXT-LEN + 1:80)
                           ADD 80 TO WS-TEXT-LEN
                       END-IF
               END-READ
           END-PERFORM
           CLOSE PAY-FILE
           CALL WS-ICSF-HASH USING WS-RC WS-RSN WS-EXIT-LEN WS-EXIT-DATA
                                   WS-OWH-COUNT WS-OWH-RULES
                                   WS-TEXT-LEN WS-TEXT
                                   WS-CHAIN-LEN WS-CHAIN
                                   WS-DIGEST-LEN WS-DIGEST

           OPEN INPUT SIG-FILE
           READ SIG-FILE
           CLOSE SIG-FILE
           MOVE SIG-REC-LEN TO WS-SIG-LEN
           MOVE SIG-REC-DATA TO WS-SIGNATURE
           CALL WS-ICSF-VERIFY USING WS-RC WS-RSN
                                     WS-EXIT-LEN WS-EXIT-DATA
                                     WS-DSV-COUNT WS-DSV-RULES
                                     WS-VERIFY-KEY-LEN WS-VERIFY-KEY
                                     WS-HASH-LEN WS-DIGEST-INFO
                                     WS-SIG-LEN WS-SIGNATURE
           IF WS-RC = 0
               DISPLAY 'CLMAUDIT: ARCHIVED SIGNATURE VERIFIED'
           ELSE
               DISPLAY 'CLMAUDIT: ARCHIVED SIGNATURE REJECTED RC='
                       WS-RC ' RSN=' WS-RSN
           END-IF
           MOVE 0 TO RETURN-CODE
           STOP RUN.
       END PROGRAM CLMAUDIT.
