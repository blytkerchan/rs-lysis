@unix
Feature: Times, owners and modes on the command line
  As someone backing up a folder tree
  I want each file's times, owner and mode to come back as they were
  So that the tree I restore is the tree I saved

  Extract sets the modification and access times to the nanosecond, and
  all nine permission bits, less the umask unless run as root or with
  --same-permissions. The set-id and sticky bits come back only with
  --preserve-setid, and a set-id bit only for an entry that ends up owned
  by its recorded owner or group. The owner and group come back when
  running as root or with --same-owner, by name and then by id.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: A file's times come back to the nanosecond
    Given "in/a.txt" was modified at "2025-06-01T12:00:00.123456789Z" and accessed at "2025-06-02T08:30:00.5Z"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" was modified at "2025-06-01T12:00:00.123456789Z"
    And "restored/in/a.txt" was accessed at "2025-06-02T08:30:00.5Z"

  Scenario: A link's time comes back, and the file it leads to isn't touched
    Given a link "in/l" to "a.txt"
    And "in/a.txt" was modified at "2025-06-01T12:00:00Z" and accessed at "2025-06-01T12:00:00Z"
    And the link "in/l" was modified at "2024-01-02T03:04:05.000000006Z"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And the link "restored/in/l" was modified at "2024-01-02T03:04:05.000000006Z"
    And "restored/in/a.txt" was modified at "2025-06-01T12:00:00Z"

  Scenario: An empty folder's time comes back
    Given a folder "in" holding the empty folder "e"
    And "in/e" was modified at "2023-03-03T03:03:03.3Z" and accessed at "2023-03-03T03:03:03.3Z"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/e" was modified at "2023-03-03T03:03:03.3Z"

  Scenario: All nine permission bits come back with --same-permissions
    Given "in/a.txt" has the mode 0o666
    And "in/sub/b.bin" has the mode 0o640
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --same-permissions out.lys -C restored" under the umask 077
    Then it succeeds
    And "restored/in/a.txt" has the mode 0o666
    And "restored/in/sub/b.bin" has the mode 0o640

  Scenario: The umask takes bits away with --no-same-permissions
    Given "in/a.txt" has the mode 0o666
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --no-same-permissions out.lys -C restored" under the umask 027
    Then it succeeds
    And "restored/in/a.txt" has the mode 0o640

  Scenario: A set-id bit is left off when the entry isn't owned by its recorded owner
    Given an archive "crafted.lys" holding "x" with the mode 0o6755, owned by someone else
    When I run lysis with "extract --no-config --preserve-setid --no-same-owner crafted.lys -C restored"
    Then it succeeds
    And "restored/x" has the mode 0o755
    And the error output mentions "the set-id bits of 1 entry were left off"

  Scenario: --no-preserve-setid overrides the config file
    Given "in/a.txt" has the mode 0o4755
    And a config file holding "preserve-setid: true"
    When I run lysis with "create -o out.lys in"
    And I run lysis with "extract --no-preserve-setid out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" has the mode 0o755

  Scenario: A time the archive can't hold is left out with a note, and the run goes on
    Given "in/a.txt" was accessed in 1969
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    And the error output mentions "left out 1 metadata item the archive can't hold"
    And the error output mentions "the access time of"
    And the error output mentions "before 1970"

  Scenario: Each time the archive can't hold is counted
    Given "in/a.txt" was accessed in 1969
    And "in/sub/b.bin" was accessed in 1969
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    And the error output mentions "left out 2 metadata items the archive can't hold"

  Scenario: The set-id bits come back only with --preserve-setid
    Given "in/a.txt" has the mode 0o4755
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C plain"
    And I run lysis with "extract --no-config --preserve-setid out.lys -C kept"
    Then it succeeds
    And "plain/in/a.txt" has the mode 0o755
    And "kept/in/a.txt" has the mode 0o4755

  Scenario: restore-metadata can leave the times alone
    Given "in/a.txt" was modified at "2001-01-01T00:00:00Z" and accessed at "2001-01-01T00:00:00Z"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --restore-metadata mode out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" was not modified at "2001-01-01T00:00:00Z"

  Scenario: record-metadata can leave the times out of the archive
    Given "in/a.txt" was modified at "2001-01-01T00:00:00Z" and accessed at "2001-01-01T00:00:00Z"
    When I run lysis with "create --no-config --record-metadata mode,owner,names -o out.lys in"
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" with no times
    And the archive "out.lys" lists "in/a.txt" with an owner

  Scenario: record-metadata in the config file can leave the times out of the archive
    Given "in/a.txt" was modified at "2001-01-01T00:00:00Z" and accessed at "2001-01-01T00:00:00Z"
    And a config file holding "record-metadata: [mode, owner, names]"
    When I run lysis with "create -o out.lys in"
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" with no times
    And the archive "out.lys" lists "in/a.txt" with an owner

  Scenario: The owner is recorded with its id and name
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" owned by the current user

  Scenario: With --same-owner, an owner name this system doesn't know falls back to the id
    Given an archive "crafted.lys" holding "x.txt" owned by the current user's id with the name "no-such-user-here"
    When I run lysis with "extract --no-config --same-owner crafted.lys -C restored"
    Then it succeeds
    And the error output mentions "1 owner name isn't known here, so its id was used"
    And "restored/x.txt" is owned by the current user

  Scenario: The owner can be set by id alone
    Given an archive "crafted.lys" holding "x.txt" owned by the current user's id with the name "no-such-user-here"
    When I run lysis with "extract --no-config --same-owner --owner-by id crafted.lys -C restored"
    Then it succeeds
    And the error output doesn't mention "isn't known here"

  Scenario: The metadata settings show in config
    Given a config file holding "record-metadata: [times, mode]\nrestore-metadata: [times]\npreserve-setid: true\nowner-by: id"
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "record-metadata: times, mode"
    And the output mentions "restore-metadata: times"
    And the output mentions "preserve-setid: true"
    And the output mentions "owner-by: id"

  Scenario: A metadata list in the config file can be one name
    Given a config file holding "record-metadata: []\nrestore-metadata: times"
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "record-metadata: none"
    And the output mentions "restore-metadata: times"

  Scenario: An unknown metadata name is refused
    When I run lysis with "create --no-config --record-metadata times,colour -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "colour"
