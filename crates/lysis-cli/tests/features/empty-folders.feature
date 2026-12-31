Feature: Empty folders on the command line
  As someone backing up a folder tree
  I want empty folders to come back when I extract
  So that the tree I restore is the tree I saved

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: An empty folder goes in and comes back out
    Given a folder "in" holding the empty folder "nothing/here"
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    When I run lysis with "list --no-config out.lys"
    Then the output mentions "in/nothing/here/"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/nothing/here" is an empty folder

  Scenario: Removing a folder's last file with --keep-folder keeps the folder
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config --keep-folder out.lys in/sub/b.bin"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/sub" is an empty folder

  Scenario: Removing a folder's last file drops the folder
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config out.lys in/sub/b.bin"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/sub" doesn't exist

  Scenario: A folder emptied on disk is kept empty by --mirror
    When I run lysis with "create --no-config -o out.lys in"
    And "in/sub/b.bin" is deleted
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/sub" is an empty folder

  Scenario: An empty folder that a file is in the way of is refused on extract
    Given a folder "in" holding the empty folder "e"
    When I run lysis with "create --no-config -o out.lys in"
    And a folder "restored/in" holding "e" that starts with "a file"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it fails with exit code 1

  Scenario: Removing a folder and a path inside it, with --keep-folder, keeps neither
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config --keep-folder out.lys in/sub/b.bin in/sub"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/sub" doesn't exist

  Scenario: A folder that became a file on disk is replaced by --mirror
    When I run lysis with "create --no-config -o out.lys in"
    And "in/sub" is deleted
    And a folder "in" holding "sub" that starts with "now a file"
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/sub" holds the same bytes as "in/sub"

  Scenario: A file that became a folder on disk is replaced by --mirror
    When I run lysis with "create --no-config -o out.lys in"
    And "in/a.txt" is deleted
    And a folder "in" holding the empty folder "a.txt/inside"
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/a.txt/inside" is an empty folder

  Scenario: An empty folder can be removed
    Given a folder "in" holding the empty folder "e"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config out.lys in/e"
    Then it succeeds
    And the output mentions "removed 1 path"
    When I run lysis with "list --no-config out.lys"
    Then the output doesn't mention "in/e/"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/e" doesn't exist
    And "restored/in/a.txt" holds the same bytes as "in/a.txt"
