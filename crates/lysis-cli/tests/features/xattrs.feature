@linux
Feature: Extended attributes on the command line
  As someone backing up a folder tree on Linux
  I want each file's extended attributes kept, and the safe ones restored
  So that tags, ACLs and labels come back, and no archive plants privileges

  Every extended attribute is recorded. Extract sets back the user.
  namespace by default, more with --xattrs all, and none with --xattrs
  none. An access list (system.posix_acl_access and _default) comes back
  only with the exact permission bits, as it sets them too. An attribute
  that grants privileges (a file capability, trusted. and most of
  security.) comes back only with --xattrs all and --preserve-setid, for a
  file owned by its recorded owner, as a set-uid bit does. An overlay
  file system's own attributes never come back.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: A user attribute comes back by default
    Given "in/a.txt" has the extended attribute "user.mime_type" set to "text/plain"
    When I run lysis with "create --no-config -o out.lys in"
    Then the archive "out.lys" lists "in/a.txt" with the extended attribute "user.mime_type"
    When I run lysis with "extract --no-config out.lys -C restored"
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
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" with no extended attributes
    When I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has no extended attribute "user.mime_type"

  Scenario: record-metadata in the config file leaves them out of the archive
    Given "in/a.txt" has the extended attribute "user.mime_type" set to "text/plain"
    And "in/sub" has the extended attribute "user.note" set to "folder"
    And a config file holding "record-metadata: [times, mode]"
    When I run lysis with "create -o out.lys in"
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" with no extended attributes
    And the archive "out.lys" lists "in/sub" with no extended attributes
    When I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has no extended attribute "user.mime_type"
    And "restored/in/sub" has no extended attribute "user.note"

  Scenario: record-metadata on the command line wins over the config file
    Given "in/a.txt" has the extended attribute "user.mime_type" set to "text/plain"
    And a config file holding "record-metadata: [times, mode]"
    When I run lysis with "create --record-metadata times,xattrs -o out.lys in"
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" with the extended attribute "user.mime_type"

  Scenario: An empty folder's attributes come back
    Given a folder "in" holding the empty folder "e"
    And "in/e" has the extended attribute "user.note" set to "empty"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/e" has the extended attribute "user.note" set to "empty"

  Scenario: A folder with files in it gets its attributes back
    Given "in/sub" has the extended attribute "user.note" set to "sub"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/sub" has the extended attribute "user.note" set to "sub"

  Scenario: A read-only folder gets its attributes back
    Given "in/sub" has the extended attribute "user.note" set to "sub"
    And "in/sub" has the mode 0o555
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --same-permissions out.lys -C restored"
    Then it succeeds
    And "restored/in/sub" has the extended attribute "user.note" set to "sub"
    And the error output doesn't mention "couldn't be set"

  Scenario: A file capability is left off without --preserve-setid
    Given an archive "crafted.lys" holding "x" with the file capability attribute
    When I run lysis with "extract --no-config --xattrs all crafted.lys -C restored"
    Then it succeeds
    And the error output mentions "1 extended attribute that grants privileges was left off"
    And "restored/x" has no extended attribute "security.capability"

  Scenario: An attribute that grants privileges is left off for a file owned by someone else
    Given an archive "crafted.lys" holding "x" with the extended attributes "trusted.lysis=v", owned by someone else
    When I run lysis with "extract --no-config --xattrs all --preserve-setid --no-same-owner crafted.lys -C restored"
    Then it succeeds
    And the error output mentions "1 extended attribute that grants privileges was left off"
    And "restored/x" has no extended attribute "trusted.lysis"

  Scenario: Attributes the system refuses are counted in one note
    Given an archive "crafted.lys" holding "x" with the extended attributes "nowhere.a=1,nowhere.b=2", owned by me
    When I run lysis with "extract --no-config --xattrs all --preserve-setid crafted.lys -C restored"
    Then it succeeds
    And the error output mentions "2 extended attributes couldn't be set"
    And the error output mentions "nowhere.a"

  Scenario: An overlay file system's attribute never comes back
    Given an archive "crafted.lys" holding "x" with the extended attributes "user.overlay.opaque=y,trusted.overlay.opaque=y", owned by me
    When I run lysis with "extract --no-config --xattrs all --preserve-setid crafted.lys -C restored"
    Then it succeeds
    And the error output mentions "2 overlay attributes were left off"
    And "restored/x" has no extended attribute "user.overlay.opaque"

  Scenario: An access list is left off without the exact permission bits
    Given an archive "crafted.lys" holding "x" with an access list that lets anyone write, owned by me
    When I run lysis with "extract --no-config --xattrs all --no-same-permissions crafted.lys -C restored"
    Then it succeeds
    And the error output mentions "1 access list was left off"
    And others can't write "restored/x"

  Scenario: An access list comes back with the exact permission bits
    Given an archive "crafted.lys" holding "x" with an access list that lets anyone write, owned by me
    When I run lysis with "extract --no-config --xattrs all --same-permissions crafted.lys -C restored"
    Then it succeeds
    And others can write "restored/x"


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
