@unix
Feature: Every folder's metadata on the command line
  As someone backing up a folder tree
  I want each folder's time, mode and attributes kept, not only an empty one's
  So that the tree I restore is the tree I saved

  Every folder collect walks gets an entry with its metadata. Extract
  sets a folder's metadata last, once everything under it is in place,
  and only on a folder it made.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: A folder with files in it gets its mode and time back
    Given "in/sub" has the mode 0o750
    And "in/sub" was modified at "2023-03-03T03:03:03.3Z" and accessed at "2023-03-03T03:03:03.3Z"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --same-permissions out.lys -C restored"
    Then it succeeds
    And "restored/in/sub" has the mode 0o750
    And "restored/in/sub" was modified at "2023-03-03T03:03:03.3Z"

  Scenario: A read-only folder comes back with its files in it
    Given "in/sub" has the mode 0o555
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --same-permissions out.lys -C restored"
    Then it succeeds
    And "restored/in/sub/b.bin" holds the same bytes as "in/sub/b.bin"
    And "restored/in/sub" has the mode 0o555

  Scenario: The folders on the way to one extracted file get their metadata
    Given "in/sub" has the mode 0o750
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --same-permissions out.lys in/sub/b.bin -C restored"
    Then it succeeds
    And "restored/in/sub" has the mode 0o750

  Scenario: An append that changes only a folder's mode lists only that folder
    When I run lysis with "create --no-config -o out.lys in"
    And "in/sub" has the mode 0o700
    And I run lysis with "append --no-config out.lys in"
    And I run lysis with "list --no-config --history out.lys"
    Then it succeeds
    And append 2 of the history replaced "in/sub"
    And the output has 5 lines

  Scenario: The listing shows every folder
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "list --no-config out.lys"
    Then the output mentions "in/sub/"
    And the output mentions "folder"

  Scenario: Removing a folder's last file still drops the folder
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config out.lys in/sub/b.bin"
    And I run lysis with "list --no-config out.lys"
    Then the output doesn't mention "in/sub/"

  Scenario: Removing the last file two folders down drops both folders, and says so
    Given a folder "in" holding the empty folder "deep/er"
    And a folder "in" holding "deep/er/x.txt" that starts with "x"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config out.lys in/deep/er/x.txt"
    Then it succeeds
    And the output mentions "removed 3 paths"
    When I run lysis with "list --no-config out.lys"
    Then the output doesn't mention "in/deep/"
    And the output mentions "in/sub/"

  Scenario: A folder extracted under another name gets its own metadata, not the old name's
    Given "in/sub" has the mode 0o750
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --same-permissions out.lys in/sub --as in/sub=in/moved -C restored"
    Then it succeeds
    And "restored/in/moved" has the mode 0o750
    And "restored/in/sub" doesn't exist
