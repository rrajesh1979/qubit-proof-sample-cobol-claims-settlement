       IDENTIFICATION DIVISION.
       PROGRAM-ID. QPCFG.
      *----------------------------------------------------------------
      * qubit-proof: reads one setting from the Language Environment
      * environment with the LE callable service CEEENV. On z/OS, set
      * settings with the ENVAR runtime option, for example in a
      * CEEOPTS DD:  ENVAR("PQ_SIGN_MODE=classical")
      * Returns spaces and length 0 when the setting is not set.
      * Certified template: do not edit. See helpers/cobol/README.md.
      *----------------------------------------------------------------
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-FUNC                 PIC S9(9) BINARY.
       01  WS-NAME-LEN             PIC S9(9) BINARY.
       01  WS-VAL-LEN              PIC S9(9) BINARY.
       01  WS-VAL-PTR              USAGE POINTER.
       01  WS-FC                   PIC X(12).
       LINKAGE SECTION.
       01  LK-NAME                 PIC X(32).
       01  LK-VALUE                PIC X(64).
       01  LK-VALUE-LEN            PIC S9(9) BINARY.
       01  LK-ENV-VALUE            PIC X(64).
       PROCEDURE DIVISION USING LK-NAME LK-VALUE LK-VALUE-LEN.
       MAIN-PARA.
           MOVE SPACES TO LK-VALUE
           MOVE 0 TO LK-VALUE-LEN
           MOVE 0 TO WS-NAME-LEN
           INSPECT LK-NAME TALLYING WS-NAME-LEN
               FOR CHARACTERS BEFORE INITIAL SPACE
           MOVE 1 TO WS-FUNC
           MOVE 0 TO WS-VAL-LEN
           SET WS-VAL-PTR TO NULL
           CALL 'CEEENV' USING WS-FUNC WS-NAME-LEN LK-NAME
                               WS-VAL-LEN WS-VAL-PTR WS-FC
           IF WS-VAL-LEN > 0 AND WS-VAL-PTR NOT = NULL
               IF WS-VAL-LEN > 64
                   MOVE 64 TO WS-VAL-LEN
               END-IF
               SET ADDRESS OF LK-ENV-VALUE TO WS-VAL-PTR
               MOVE LK-ENV-VALUE(1:WS-VAL-LEN) TO LK-VALUE
               MOVE WS-VAL-LEN TO LK-VALUE-LEN
           END-IF
           GOBACK.
       END PROGRAM QPCFG.
