Feature: Appending, renaming and removing on the command line
  As someone backing up a folder again and again
  I want to add what changed, rename and remove files in an archive
  So that one archive keeps every version without starting over

  Each of append, rename and remove adds a delta to the archive; nothing
  written before changes.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: An append adds new files and keeps the old ones
    When I run lysis with "create --no-config -o out.lys in"
    And a folder "in" holding "c.txt" that starts with "new"
    And I run lysis with "append --no-config out.lys in"
    Then it succeeds
    And the output mentions "1 compressed"
    When I run lysis with "list --no-config out.lys"
    Then the output lists "in/a.txt" and "in/c.txt"
    And the output mentions "in/sub/b.bin"

  Scenario: An append needs an archive that exists
    When I run lysis with "append --no-config missing.lys in"
    Then it fails with exit code 1
    And "missing.lys" doesn't exist

  Scenario: An append keeps files that are gone from disk
    When I run lysis with "create --no-config -o out.lys in"
    And "in/sub/b.bin" is deleted
    And I run lysis with "append --no-config out.lys in"
    Then it succeeds
    When I run lysis with "list --no-config out.lys"
    Then the output mentions "in/sub/b.bin"

  Scenario: An append with --mirror records files that are gone from disk
    When I run lysis with "create --no-config -o out.lys in"
    And "in/sub/b.bin" is deleted
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    And the output mentions "1 removed"
    When I run lysis with "list --no-config out.lys"
    Then the output doesn't mention "b.bin"
    When I run lysis with "list --no-config --history out.lys"
    Then append 2 of the history removed "in/sub/b.bin"

  Scenario: --mirror removes only under the paths given
    Given a folder "other" holding "o.txt" that starts with "other"
    When I run lysis with "create --no-config -o out.lys in other"
    And "other/o.txt" is deleted
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    When I run lysis with "list --no-config out.lys"
    Then the output mentions "other/o.txt"

  Scenario: Removing a folder takes everything under it away, and says the data stays
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config out.lys in/sub"
    Then it succeeds
    And the output mentions "removed 2 paths"
    And the error output mentions "still in the archive file"
    When I run lysis with "list --no-config out.lys"
    Then the output doesn't mention "b.bin"

  Scenario: Removing a path the archive doesn't hold fails and changes nothing
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config out.lys in/nothing"
    Then it fails with exit code 1
    And the error output mentions "isn't in the archive"
    When I run lysis with "list --no-config --history out.lys"
    Then the output has 4 lines

  Scenario: Renaming a file keeps its bytes
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "rename --no-config out.lys in/a.txt in/z.txt"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/z.txt" holds the same bytes as "in/a.txt"
    And "restored/in/a.txt" doesn't exist

  Scenario: Renaming onto a path that exists is refused
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "rename --no-config out.lys in/a.txt in/sub/b.bin"
    Then it fails with exit code 1
    And the error output mentions "already exists"

  Scenario: Extracting a file under another name leaves the archive as it is
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored --as in/a.txt=renamed.txt"
    Then it succeeds
    And "restored/renamed.txt" holds the same bytes as "in/a.txt"
    And "restored/in/a.txt" doesn't exist
    And "restored/in/sub/b.bin" holds the same bytes as "in/sub/b.bin"
    When I run lysis with "list --no-config out.lys"
    Then the output lists "in/a.txt" and "in/sub/b.bin"

  Scenario: Extracting a folder under another name moves everything under it
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored --as in/sub=moved"
    Then it succeeds
    And "restored/moved/b.bin" holds the same bytes as "in/sub/b.bin"

  Scenario: An extract name that leaves the folder is refused
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored --as in/a.txt=../x.txt"
    Then it fails with exit code 1
    And "x.txt" doesn't exist

  Scenario: An extract name that collides with another file is refused
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored --as in/a.txt=in/sub/b.bin"
    Then it fails with exit code 1
    And the error output mentions "the same file"

  Scenario: An encrypted archive takes an append with its password
    Given a password file "pw.txt" holding "correct horse"
    When I run lysis with "create --no-config --argon2-profile owasp-12mib --password-file pw.txt -o out.lys in"
    And a folder "in" holding "c.txt" that starts with "new"
    And I run lysis with "append --no-config out.lys in"
    Then it fails with exit code 1
    And the error output mentions "encrypted"
    When I run lysis with "append --no-config --password-file pw.txt out.lys in"
    Then it succeeds
    When I run lysis with "list --no-config --password-file pw.txt out.lys"
    Then the output lists "in/a.txt" and "in/c.txt"
