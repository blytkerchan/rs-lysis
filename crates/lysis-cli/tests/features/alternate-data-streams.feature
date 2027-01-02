@windows
Feature: Alternate data streams on the command line
  As someone backing up a folder tree on Windows
  I want each file's and folder's named data streams to come back
  So that a restored file keeps its mark of the web and the data programs keep beside it

  create records each file's and folder's alternate data streams unless
  record-metadata leaves out streams, and extract writes them back unless
  restore-metadata leaves them out. An archive that carries a mark of the
  web (a Zone.Identifier stream) puts that mark on every file it
  extracts, whatever restore-metadata says, and a mark recorded in the
  archive comes back only when its zone is at least as untrusted as the
  archive's own, so an archive can't mark its files as safer than itself.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes
    And "in/a.txt" has the stream "notes" holding "beside the file"

  Scenario: A file's stream comes back
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the stream "notes" holding "beside the file"
    And "restored/in/a.txt" holds the same bytes as "in/a.txt"

  Scenario: A folder's stream comes back
    Given "in/sub" has the stream "tag" holding "a folder's own"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/sub" has the stream "tag" holding "a folder's own"

  Scenario: record-metadata in the config file leaves streams out of the archive
    Given a config file holding "record-metadata: [times, mode, win-attributes]"
    When I run lysis with "create -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has no stream "notes"

  Scenario: restore-metadata without streams leaves them off
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --restore-metadata times,mode out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has no stream "notes"

  Scenario: The archive's mark of the web goes on every file it extracts
    When I run lysis with "create --no-config -o out.lys in"
    And "out.lys" has the mark of the web of zone 3
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the mark of the web of zone 3
    And "restored/in/sub/b.bin" has the mark of the web of zone 3

  Scenario: The archive's mark goes on even when no metadata is restored
    When I run lysis with "create --no-config -o out.lys in"
    And "out.lys" has the mark of the web of zone 3
    And I run lysis with "extract --no-config --restore-metadata none out.lys -C restored"
    Then it succeeds
    And "restored/in/sub/b.bin" has the mark of the web of zone 3

  Scenario: A recorded mark never lowers the archive's
    Given "in/a.txt" has the mark of the web of zone 1
    When I run lysis with "create --no-config -o out.lys in"
    And "out.lys" has the mark of the web of zone 3
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the mark of the web of zone 3

  Scenario: A recorded mark that is stricter than the archive's is kept
    Given "in/a.txt" has the mark of the web of zone 4
    When I run lysis with "create --no-config -o out.lys in"
    And "out.lys" has the mark of the web of zone 3
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the mark of the web of zone 4

  Scenario: Without a mark on the archive, a recorded mark comes back as it was
    Given "in/a.txt" has the mark of the web of zone 1
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the mark of the web of zone 1
    And "restored/in/sub/b.bin" has no stream "Zone.Identifier"

  Scenario: A recorded mark keeps its download address by default
    Given "in/a.txt" has the mark of the web of zone 3 from "https://example.com/a.zip"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the mark of the web of zone 3 from "https://example.com/a.zip"

  Scenario: --drop-mark-addresses on create records a plain mark
    Given "in/a.txt" has the mark of the web of zone 3 from "https://example.com/a.zip"
    When I run lysis with "create --no-config --drop-mark-addresses -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the plain mark of the web of zone 3

  Scenario: mark-addresses drop in the config file drops the archive's addresses on extract
    Given a config file holding "mark-addresses: drop"
    When I run lysis with "create --no-config -o out.lys in"
    And "out.lys" has the mark of the web of zone 3 from "https://example.com/out.lys"
    And I run lysis with "extract out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the plain mark of the web of zone 3

  Scenario: --drop-mark-addresses on extract drops a recorded mark's address
    Given "in/a.txt" has the mark of the web of zone 3 from "https://example.com/a.zip"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --drop-mark-addresses out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the plain mark of the web of zone 3

  Scenario: Dropping addresses never lowers the archive's mark
    Given "in/a.txt" has the mark of the web of zone 1 from "https://example.com/a.zip"
    When I run lysis with "create --no-config -o out.lys in"
    And "out.lys" has the mark of the web of zone 4 from "https://example.com/out.lys"
    And I run lysis with "extract --no-config --drop-mark-addresses out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the plain mark of the web of zone 4

  Scenario: Dropping addresses keeps a recorded mark that is stricter than the archive's
    Given "in/a.txt" has the mark of the web of zone 4 from "https://example.com/a.zip"
    When I run lysis with "create --no-config -o out.lys in"
    And "out.lys" has the mark of the web of zone 3 from "https://example.com/out.lys"
    And I run lysis with "extract --no-config --drop-mark-addresses out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the plain mark of the web of zone 4
