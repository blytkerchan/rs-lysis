@linux
Feature: Extended attributes on the command line
  As someone backing up a folder tree on Linux
  I want each file's extended attributes kept, and the safe ones restored
  So that tags, ACLs and labels come back, and no archive plants privileges

  Every extended attribute is recorded. Extract sets back the user.
  namespace by default, every namespace with --xattrs all, and none with
  --xattrs none. A file capability (security.capability) comes back only
  with --xattrs all and --preserve-setid, for a file owned by its recorded
  owner, as a set-uid bit does.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: A user attribute comes back by default
    Given "in/a.txt" has the extended attribute "user.mime_type" set to "text/plain"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the extended attribute "user.mime_type" set to "text/plain"

  Scenario: --xattrs none leaves them off
    Given "in/a.txt" has the extended attribute "user.mime_type" set to "text/plain"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --xattrs none out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has no extended attribute "user.mime_type"

  Scenario: record-metadata can leave them out of the archive
    Given "in/a.txt" has the extended attribute "user.mime_type" set to "text/plain"
    When I run lysis with "create --no-config --record-metadata times,mode -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has no extended attribute "user.mime_type"

  Scenario: An empty folder's attributes come back
    Given a folder "in" holding the empty folder "e"
    And "in/e" has the extended attribute "user.note" set to "empty"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/e" has the extended attribute "user.note" set to "empty"

  Scenario: A file capability is left off without --preserve-setid
    Given an archive "crafted.lys" holding "x" with the file capability attribute
    When I run lysis with "extract --no-config --xattrs all crafted.lys -C restored"
    Then it succeeds
    And the error output mentions "1 file capability was left off"
    And "restored/x" has no extended attribute "security.capability"

  Scenario: The xattrs setting shows in config
    Given a config file holding "xattrs: all\nrecord-metadata: [xattrs]"
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "xattrs: all"
    And the output mentions "record-metadata: xattrs"

  Scenario: An unknown xattrs value is refused
    When I run lysis with "extract --no-config --xattrs some out.lys"
    Then it fails with exit code 2
    And the error output mentions "some"
