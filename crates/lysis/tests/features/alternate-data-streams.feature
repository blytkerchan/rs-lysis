Feature: Alternate data streams in the archive
  As someone backing up files from NTFS or ReFS
  I want each file's named data streams kept with it
  So that a restored file still has its mark of the web and the data programs keep beside it

  An entry's metadata may carry streams [8], a list of named streams,
  each naming a content of the manifest, so a stream is chunked,
  compressed and deduplicated as a file is. The reader refuses a stream
  name that is empty, longer than 255 characters, or holds a NUL, a colon,
  a slash or a backslash, names out of order or the same but for case,
  a stream whose content the archive doesn't list, a link with streams,
  and more streams on one entry than max-streams.

  Scenario: A file's streams are stored as contents
    Given a new archive with the default options
    When I add "a.txt" holding "main", with the stream "notes" holding "side"
    And I finish the new archive
    Then the archive lists "a.txt" with the streams "notes"
    And the stream "notes" of "a.txt" holds "side"

  Scenario: Streams with the same bytes are stored once
    Given a new archive with the default options
    When I add "a.txt" holding "one", with the stream "Zone.Identifier" holding "[ZoneTransfer] ZoneId=3"
    And I add "b.txt" holding "two", with the stream "Zone.Identifier" holding "[ZoneTransfer] ZoneId=3"
    And I finish the new archive
    Then the archive holds 3 contents

  Scenario: record-metadata without streams leaves them out
    Given a new archive that records no streams
    When I add "a.txt" holding "main", with the stream "notes" holding "side"
    And I finish the new archive
    Then the archive lists "a.txt" with no streams

  Scenario Outline: A bad stream name is refused
    Given an archive holding "a.txt" containing "one"
    When the newest manifest adds to "a.txt" a stream named <name> holding its own content
    Then opening the archive fails, saying "stream name"

    Examples:
      | name                |
      | ""                  |
      | "a:b"               |
      | "a/b"               |
      | with a backslash    |
      | with a NUL          |
      | 256 "x" characters  |

  Scenario: Streams out of order are refused
    Given an archive holding "a.txt" containing "one"
    When the newest manifest adds to "a.txt" the streams "b" and then "a"
    Then opening the archive fails, saying "in order"

  Scenario: Two streams whose names differ only in case are refused
    Given an archive holding "a.txt" containing "one"
    When the newest manifest adds to "a.txt" the streams "Notes" and then "notes"
    Then opening the archive fails, saying "the same stream"

  Scenario: A stream whose content the archive doesn't list is refused
    Given an archive holding "a.txt" containing "one"
    When the newest manifest adds to "a.txt" a stream named "notes" whose content isn't listed
    Then opening the archive fails, saying "a content the archive doesn't list"

  Scenario: More streams than max-streams are refused
    Given an archive holding "a.txt" containing "one"
    When the newest manifest adds to "a.txt" 65 streams holding its own content
    Then opening the archive fails, saying "max-streams"

  Scenario: A link's streams are refused
    Given an archive holding "a.txt" containing "one"
    When the newest manifest also lists the link "l" to "a.txt", with a stream
    Then opening the archive fails, saying "stream"

  Scenario: A changed stream lists the file again in an append
    Given a new archive with the default options
    When I add "a.txt" holding "main", with the stream "notes" holding "side"
    And I finish the new archive
    And I append "a.txt" holding "main", with the stream "notes" holding "changed"
    Then the newest manifest lists "a.txt"
    And the stream "notes" of "a.txt" holds "changed"

  Rule: A mark of the web keeps its download addresses unless mark-addresses is drop

    Windows' mark of the web can name the page and the file a download came
    from (ReferrerUrl and HostUrl). With mark-addresses set to drop, a mark
    is stored as a plain mark of the same zone, with no addresses; a mark
    whose zone can't be read is stored as the restricted zone's, the
    strictest, since Windows might read it as any zone.

    Scenario: A mark of the web keeps its addresses by default
      Given a new archive with the default options
      When I add "a.txt" holding "main", with a mark of the web for zone 3 from "https://example.com/a.zip"
      And I finish the new archive
      Then the stream "Zone.Identifier" of "a.txt" holds the mark for zone 3 from "https://example.com/a.zip"

    Scenario: Dropping mark addresses stores a plain mark of the same zone
      Given a new archive that drops mark addresses
      When I add "a.txt" holding "main", with a mark of the web for zone 4 from "https://example.com/a.zip"
      And I finish the new archive
      Then the stream "Zone.Identifier" of "a.txt" holds the plain mark for zone 4

    Scenario: Dropping mark addresses stores a mark whose zone can't be read as the restricted zone's
      Given a new archive that drops mark addresses
      When I add "a.txt" holding "main", with the stream "zone.identifier" holding "HostUrl=https://example.com/a.zip"
      And I finish the new archive
      Then the stream "zone.identifier" of "a.txt" holds the plain mark for zone 4

    Scenario: Dropping mark addresses leaves other streams as they are
      Given a new archive that drops mark addresses
      When I add "a.txt" holding "main", with the stream "notes" holding "HostUrl=https://example.com/a.zip"
      And I finish the new archive
      Then the stream "notes" of "a.txt" holds "HostUrl=https://example.com/a.zip"
