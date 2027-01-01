Feature: Times, owners and modes
  As someone backing up a folder tree
  I want each entry's times, owner, group and mode kept with it
  So that extract can give the tree back as it was

  Each file, empty folder and link can carry its modification time and
  mode, and metadata with its access, creation and change times, its owner
  and group (each an id and, when known, a name) and its Windows
  attributes. Every time is a GeneralizedTime with a fraction of a second,
  down to the nanosecond (Windows keeps 100 ns), with no trailing zeros.
  Extended attributes are kept sorted by name, POSIX ACLs among them, and a
  Windows security descriptor in its self-relative form. record-metadata
  says which of times, owner, names, mode, win-attributes, xattrs and
  win-security are kept.

  Scenario: An entry's times and owners are kept to the nanosecond
    Given a new archive with the default options
    When I add the file "a.txt" with times, owners, a mode, extended attributes and a security descriptor
    And I add the link "l" to "a.txt" with times and owners
    And I finish the new archive
    Then the archive lists "a.txt" modified at "2025-06-01T12:00:00.1234567Z"
    And the archive lists "a.txt" accessed at "2025-06-02T08:30:00.5Z"
    And the archive lists "a.txt" owned by 1000 "ron" in the group 100 "users"
    And the archive lists "a.txt" with the mode 0o4755
    And the archive lists "l" owned by 1000 "ron" in the group 100 "users"
    And the archive lists "a.txt" with the extended attributes "user.a=1 user.b=2"
    And the archive lists "a.txt" with its security descriptor

  Scenario: An entry with nothing to record carries no metadata
    Given a new archive with the default options
    When I add the file "a.txt" with no times, owners or mode
    And I finish the new archive
    Then the archive lists "a.txt" with no metadata

  Scenario: record-metadata leaves out what it doesn't name
    Given a new archive recording only "mode,owner"
    When I add the file "a.txt" with times, owners, a mode, extended attributes and a security descriptor
    And I finish the new archive
    Then the archive lists "a.txt" with no times
    And the archive lists "a.txt" owned by 1000 in the group 100, with no names
    And the archive lists "a.txt" with the mode 0o4755
    And the archive lists "a.txt" with no extended attributes or security descriptor

  Scenario: record-metadata can keep the names and drop the ids
    Given a new archive recording only "names"
    When I add the file "a.txt" with times, owners, a mode, extended attributes and a security descriptor
    And I finish the new archive
    Then the archive lists "a.txt" owned by "ron" in the group "users", with no ids
    And the archive lists "a.txt" with no mode

  Scenario: What the format can't hold is left out and counted, not refused
    Given a new archive with the default options
    When I add the file "a.txt" owned by 7 with a name of 257 letters and accessed in 1969
    And I finish the new archive
    Then the archive lists "a.txt" owned by 7, with no name and no access time
    And the report says 2 metadata items were left out, the first "the access time"

  Scenario: An extended attribute past max-xattr-size is left out and counted
    Given a new archive with the default options
    When I add the file "a.txt" with an extended attribute of 65537 octets
    And I finish the new archive
    Then the archive lists "a.txt" with the extended attributes "user.small=s"
    And the report says 1 metadata items were left out, the first "user.big"

  Scenario: An extended attribute whose name has a control character is left out and counted
    Given a new archive with the default options
    When I add the file "a.txt" with the extended attributes "user.a", "user.b" and one whose name holds an escape
    And I finish the new archive
    Then the archive lists "a.txt" with the extended attributes "user.a=1 user.b=1"
    And the report says 1 metadata items were left out, the first "a control character"

  Scenario: Extended attributes past the writer's max-xattrs are left out and counted
    Given a new archive that records at most 1 extended attribute per entry
    When I add the file "a.txt" with the extended attributes "user.a", "user.b" and "user.c"
    And I finish the new archive
    Then the archive lists "a.txt" with the extended attributes "user.a=1"
    And the report says 2 metadata items were left out, the first "past 1"

  Scenario: Attributes that couldn't be read are counted
    Given a new archive with the default options
    When I add the file "a.txt" whose extended attributes couldn't be read
    And I finish the new archive
    Then the report says 1 metadata items were left out, the first "couldn't be read"

  Scenario: The reader holds extended attributes to its limits
    Given a new archive with the default options
    When I add the file "a.txt" with an extended attribute of 2000 octets
    And I finish the new archive
    Then opening the archive with max-xattrs of 1 fails, saying "more than max-xattrs (1)"
    And opening the archive with max-xattr-size of 1024 fails, saying "past max-xattr-size (1024 octets)"

  Scenario: An append that only reads files lists none of them again
    Given a new archive with the default options
    When I add the file "a.txt" with times, owners, a mode, extended attributes and a security descriptor
    And I finish the new archive
    And I append "a.txt" again, accessed and changed later but otherwise the same
    Then the newest manifest lists no files

  Scenario Outline: Metadata a writer couldn't have written is refused when opened
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "b.txt" containing "b"
    And the newest manifest gives "b.txt" <what>
    Then opening the archive fails, saying "<why>"

    Examples:
      | what                                   | why                          |
      | the mode 0o17777                       | has more than 12 bits        |
      | metadata with nothing in it            | is there but empty           |
      | the Windows attributes 0x10            | aren't ones a program can set |
      | an owner with neither an id nor a name | neither an id nor a name     |
      | an owner whose name has a line break   | a control character          |
      | an owner with an empty name            | is empty                     |
      | an owner with the id 4294967295        | which no system gives out    |
      | two extended attributes out of order   | not sorted and unique        |
      | the same extended attribute twice      | not sorted and unique        |
      | an empty list of extended attributes   | are there but empty          |
      | an extended attribute with an empty name | its name is empty          |
      | an extended attribute whose name holds a NUL | holds a NUL            |
      | a security descriptor cut short        | runs past its end            |
      | a security descriptor with an audit list | an audit list              |
      | an extended attribute whose name holds an escape | a control character |
      | a security descriptor with no owner    | has no owner                 |
      | a security descriptor with no group    | has no group                 |
      | a security descriptor with no access list | has no access list        |
      | a security descriptor with a null access list | null access list      |

  Scenario: A link's security descriptor is refused when opened
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the link "m" to "a.txt", with a security descriptor
    Then opening the archive fails, saying "a link has no security descriptor"

  Scenario: A link's metadata is checked when opened
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the link "m" to "a.txt", with metadata with nothing in it
    Then opening the archive fails, saying "is there but empty"
