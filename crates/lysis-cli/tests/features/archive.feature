Feature: Creating, listing, extracting and verifying archives
  As someone keeping files for years
  I want to put a folder into an archive and get it back exactly
  So that I can trust the archive to hold what I gave it

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: A folder goes in and comes back out
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    When I run lysis with "list --no-config out.lys"
    Then it succeeds
    And the output lists "in/a.txt" and "in/sub/b.bin"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" holds the same bytes as "in/a.txt"
    And "restored/in/sub/b.bin" holds the same bytes as "in/sub/b.bin"
    When I run lysis with "verify --no-config out.lys"
    Then it succeeds
    And the output mentions "2 contents"

  Scenario: The history lists what each append changed
    When I run lysis with "create --no-config -o out.lys in"
    And "out.lys" gets an append that replaces "in/a.txt", adds "in/c.txt" and removes "in/sub/b.bin"
    And I run lysis with "list --no-config --history out.lys"
    Then it succeeds
    And the output has 7 lines
    And append 1 of the history added "in"
    And append 1 of the history added "in/sub"
    And append 1 of the history added "in/a.txt"
    And append 1 of the history added "in/sub/b.bin"
    And append 2 of the history added "in/c.txt"
    And append 2 of the history replaced "in/a.txt"
    And append 2 of the history removed "in/sub/b.bin"
    When I run lysis with "list --no-config out.lys"
    Then the output lists "in/a.txt" and "in/c.txt"
    And the output doesn't mention "b.bin"

  Scenario: Extracting only some paths
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored in/sub"
    Then it succeeds
    And "restored/in/sub/b.bin" holds the same bytes as "in/sub/b.bin"
    And "restored/in/a.txt" doesn't exist

  Scenario: Extract doesn't overwrite a file unless told to
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys"
    Then it fails with exit code 1
    And the error output mentions "already exists"
    When I run lysis with "extract --no-config --overwrite out.lys"
    Then it succeeds

  Scenario: Create doesn't replace an existing archive
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "create --no-config -o out.lys in"
    Then it fails with exit code 1
    And the error output mentions "already exists"

  Scenario: Codecs can be excluded on the command line
    When I run lysis with "create --no-config --exclude-codec zstd --exclude-codec xz -o out.lys in"
    And I run lysis with "list --no-config out.lys"
    Then the output lists "in/a.txt" with the codec "stored"

  Scenario: A damaged archive fails to verify
    When I run lysis with "create --no-config -o out.lys in"
    And one byte in the middle of "out.lys" is changed
    And I run lysis with "verify --no-config out.lys"
    Then it fails with exit code 1

  Scenario: Paths that leave the current folder are refused
    When I run lysis with "create --no-config -o out.lys ../elsewhere"
    Then it fails with exit code 2
    And the error output mentions "relative"
