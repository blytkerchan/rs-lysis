@unix
Feature: Symbolic links on the command line
  As someone backing up a folder tree
  I want links inside the tree kept as links, and links out of it left out
  So that the tree I restore is the tree I saved, and nothing points out of it

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: A link inside the tree goes in and comes back out as a link
    Given a link "in/l" to "sub/b.bin"
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    When I run lysis with "list --no-config out.lys"
    Then the output mentions "in/l -> sub/b.bin"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/l" is a link to "sub/b.bin"
    And "restored/in/sub/b.bin" holds the same bytes as "in/sub/b.bin"

  Scenario: A link out of the tree is left out and named
    Given a link "in/out" to "../../elsewhere"
    And a link "in/abs" to "/etc"
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/out: it leads out of the archive"
    And the error output mentions "skipped in/abs"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/out" doesn't exist
    And "restored/in/abs" doesn't exist

  Scenario: A link out of the tree can be an error
    Given a link "in/out" to "../../elsewhere"
    When I run lysis with "create --no-config --outside-links error -o out.lys in"
    Then it fails with exit code 1
    And the error output mentions "in/out"
    And "out.lys" doesn't exist

  Scenario: Links can be left out on create
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config --inside-links skip -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/l" doesn't exist

  Scenario: Links can be left out on extract
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --links skip out.lys -C restored"
    Then it succeeds
    And "restored/in/l" doesn't exist
    And "restored/in/a.txt" holds the same bytes as "in/a.txt"

  Scenario: A link is not made over a file that is there
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config -o out.lys in"
    And a folder "restored/in" holding "l" that starts with "a file"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it fails with exit code 1
    And "restored/in/a.txt" doesn't exist

  Scenario: --overwrite replaces a link that is there, without writing through it
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config -o out.lys in"
    And a link "restored/in/l" to "sub/b.bin"
    And I run lysis with "extract --no-config --overwrite out.lys -C restored"
    Then it succeeds
    And "restored/in/l" is a link to "a.txt"

  Scenario: A folder whose only link was left out is kept as an empty folder
    Given a link "in/odd/out" to "/etc"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/odd" is an empty folder

  Scenario: A file that became a link on disk is replaced by --mirror
    When I run lysis with "create --no-config -o out.lys in"
    And "in/a.txt" is deleted
    And a link "in/a.txt" to "sub/b.bin"
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/a.txt" is a link to "sub/b.bin"
