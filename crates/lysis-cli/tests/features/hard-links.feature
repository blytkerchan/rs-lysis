Feature: Hard links on the command line
  As someone backing up a folder tree that uses hard links
  I want names that were one file on disk to come back as one file
  So that the tree I restore takes the room it took, and a change through one name shows in the others

  Files that were one file on disk share a link group in the archive, and
  extract makes every later name of a group a hard link to the first.
  When a link can't be made there, that name gets a copy, and a note
  counts them. --no-hard-links records each name as a plain file on
  create, and makes copies on extract. The archive holds no inode
  numbers: a group is only a number inside the archive.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes
    And "in/sub/c.txt" is a hard link to "in/a.txt"

  Scenario: Two names of one file come back as one file
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" and "restored/in/sub/c.txt" are one file

  Scenario: list shows the later name as a hard link
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "list --no-config out.lys"
    Then the output mentions "in/sub/c.txt" on a line that mentions "hard link to in/a.txt"

  Scenario: A file whose other name isn't collected is a plain file
    When I run lysis with "create --no-config -o out.lys in/sub"
    And I run lysis with "list --no-config out.lys"
    Then the output doesn't mention "hard link"

  Scenario: --no-hard-links on create records plain files
    When I run lysis with "create --no-config --no-hard-links -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" and "restored/in/sub/c.txt" are two files with the same bytes

  Scenario: hard-links false in the config file records plain files
    Given a config file holding "hard-links: false"
    When I run lysis with "create -o out.lys in"
    And I run lysis with "list --no-config out.lys"
    Then the output doesn't mention "hard link"

  Scenario: --no-hard-links on extract makes copies
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --no-hard-links out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" and "restored/in/sub/c.txt" are two files with the same bytes

  Scenario: Extracting one name of a group gives a plain file
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored in/sub/c.txt"
    Then it succeeds
    And "restored/in/sub/c.txt" holds the same bytes as "in/a.txt"
    And "restored/in/a.txt" doesn't exist

  Scenario: A renamed name keeps its link
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "rename --no-config out.lys in/sub/c.txt in/d.txt"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" and "restored/in/d.txt" are one file

  Scenario: Removing one name leaves the other
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "remove --no-config out.lys in/a.txt"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/sub/c.txt" holds the same bytes as "in/a.txt"

  Scenario: An append that adds a name puts it in the group
    When I run lysis with "create --no-config -o out.lys in"
    Given "in/e.txt" is a hard link to "in/a.txt"
    When I run lysis with "append --no-config out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" and "restored/in/e.txt" are one file
    And "restored/in/a.txt" and "restored/in/sub/c.txt" are one file

  Scenario: The hard-links setting shows in config
    Given a config file holding "hard-links: false"
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "hard-links: false"

  Scenario: Extracting again with --overwrite keeps the names one file
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    And I run lysis with "extract --no-config --overwrite out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" and "restored/in/sub/c.txt" are one file

  Scenario: An append after a rename links the names it finds on disk
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "rename --no-config out.lys in/sub/c.txt in/d.txt"
    And I run lysis with "append --no-config out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/d.txt" holds the same bytes as "in/a.txt"
    And "restored/in/a.txt" and "restored/in/sub/c.txt" are one file

  Scenario: An append with --mirror that finds one name gone keeps the other
    When I run lysis with "create --no-config -o out.lys in"
    And "in/sub/c.txt" is deleted
    And I run lysis with "append --no-config --mirror out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" holds the same bytes as "in/a.txt"
    And "restored/in/sub/c.txt" doesn't exist
