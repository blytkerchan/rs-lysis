Feature: Writing with prep plugins
  A writer given prep plugins offers each file to them by its name and
  first octets. When a step takes the file, the writer preps it once and
  races the usual codecs on both the file and the prepped stream; a
  prepped candidate wins whenever it is smaller, counting its params
  (Ronald, 2026-12-25: "any gain is enough"). The winner is decoded and,
  when prepped, undone by the plugins and checked against the file before
  it is kept, and the finished archive is read back through them.

  Scenario: A file a prep step takes is written prepped when that is smaller
    Given a new archive with prep plugins that work
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I finish the new archive
    Then the content of "a.zip" is prepped by plugin step 0 into 20000 octets
    And the newest manifest's table lists "1.3.6.1.4.1.49974.1.0.1.2.99.2.1" in format 1 by "fake-prep 1.0.0"
    And the report says "a.zip" was prepped and a prepped candidate won
    And the report says every content was checked after writing
    And the prep plugins undid 2 streams
    And the prep plugins let go of 1 file
    And extracting "a.zip" with the prep plugins gives back what was added

  Scenario: A file no prep step takes is written as before
    Given a new archive with prep plugins that work
    When I add "a.txt" holding 2000 bytes of repeated text
    And I finish the new archive
    Then "a.txt" has no prep steps
    And the manifest has no table of plugin steps
    And the report says no prep step took "a.txt"
    And the prep plugins were asked only whether they take "a.txt"

  Scenario: An empty file is never offered to a prep step
    Given a new archive with prep plugins that work
    When I add "empty.zip" holding 0 octets a prep step can shrink
    And I finish the new archive
    Then "empty.zip" has no prep steps
    And the prep plugins were asked nothing

  Scenario: A prepped stream that isn't smaller is not kept
    Given a new archive with prep plugins whose stream is no smaller
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I finish the new archive
    Then "a.zip" has no prep steps
    And the manifest has no table of plugin steps
    And the report says "a.zip" was prepped into 20001 octets but no prepped candidate won
    And extracting "a.zip" gives back what was added

  Scenario Outline: A step that <does> leaves the file unprepped, and the report says so
    Given a new archive with prep plugins that <behave>
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I finish the new archive
    Then "a.zip" has no prep steps
    And the manifest has no table of plugin steps
    And the report says "a.zip" wasn't prepped: "<why>"
    And the prep plugins let go of 1 file
    And extracting "a.zip" gives back what was added

    Examples:
      | does                          | behave                             | why                                                                         |
      | declines                      | decline                            | the prep step declined it                                                   |
      | fails                         | fail, saying "out of patience"     | the prep step failed: a plugin failed: out of patience                      |
      | can't say whether it takes it | can't say whether they take it     | no prep step could say whether it takes the file: a plugin failed: no answer |
      | names a codec                 | name a codec as their step         | is a codec, not a prep step                                                 |
      | names a bad implementation    | name a step with no implementation | a plugin step's implementation must be 1 to 128 octets                      |
      | names format version 0        | name format version 0              | has format version 0; versions start at 1                                   |
      | gives an empty stream         | give an empty stream               | the prep step gave an empty stream                                          |
      | gives long params             | give params longer than 1 KiB      | the prep step's params are longer than 1024 octets                          |

  Scenario: A prepped stream that is already a blob in the archive isn't used
    Given a new archive with prep plugins that work
    When I add "p.bin" holding the prepped stream of "a.zip" at 20000 octets
    And I add "a.zip" holding 20000 octets a prep step can shrink
    And I finish the new archive
    Then "a.zip" has no prep steps
    And the report says "a.zip" wasn't prepped: "its prepped stream is already a blob in the archive"

  Scenario: A prepped stream past the writer's plugin stream limit is not used
    Given a new archive with prep plugins that give more than they may, and a plugin stream limit of 30000 octets
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I finish the new archive
    Then "a.zip" has no prep steps
    And the report says "a.zip" wasn't prepped: "the prep step gave more than the 30000 octets it may"

  Scenario: A prepped stream that doesn't undo to the file is not kept
    Given a new archive with prep plugins that undo wrongly
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I finish the new archive
    Then "a.zip" has no prep steps
    And the report's fallbacks for "a.zip" say "the prepped stream doesn't undo to the file"
    And extracting "a.zip" gives back what was added

  Scenario: A file larger than the writer's plugin stream limit is not offered
    Given a new archive with prep plugins that work and a plugin stream limit of 10000 octets
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I finish the new archive
    Then "a.zip" has no prep steps
    And the prep plugins were asked nothing

  Scenario: The writer's plugin stream limit can't pass the reader's default
    When I try to start an archive with a plugin stream limit of 2 GiB
    Then starting the archive fails, saying "max-plugin-stream must be 1 KiB to the reader's default of 1 GiB"

  Scenario: Files prepped by the same step share one table entry
    Given a new archive with prep plugins that work
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I add "b.zip" holding 30000 octets a prep step can shrink
    And I finish the new archive
    Then the content of "a.zip" is prepped by plugin step 0 into 20000 octets
    And the content of "b.zip" is prepped by plugin step 0 into 30000 octets
    And the newest manifest's table has 1 entry

  Scenario: An append adds a table entry only for a step the chain doesn't list yet
    Given an archive written with prep plugins that work holding "a.zip"
    When I append "b.zip" holding 30000 octets a prep step can shrink, with prep plugins that work
    Then the content of "b.zip" is prepped by plugin step 0 into 30000 octets
    And the manifest has no table of plugin steps
    When I append "c.zip" holding 40000 octets a prep step can shrink, with prep plugins built as "fake-prep 1.1.0"
    Then the content of "c.zip" is prepped by plugin step 1 into 40000 octets
    And the newest manifest's table lists "1.3.6.1.4.1.49974.1.0.1.2.99.2.1" in format 1 by "fake-prep 1.1.0"
    And the newest manifest's table has 1 entry
    And extracting "a.zip" with the prep plugins gives back what was added
    And extracting "c.zip" with the prep plugins gives back what was added
    And verifying the archive with the plugins succeeds

  Scenario: An append doesn't give a damaged index the meaning of a new step
    Given a crafted archive
    And its "good.bin" is a stored blob prepped by plugin step 0
    When I append "b.zip" holding 30000 octets a prep step can shrink, with prep plugins that work
    Then "b.zip" has no prep steps
    And the report says "b.zip" wasn't prepped: "the archive's table can't take its step: not a valid Lysis archive: a content already in the archive refers to plugin step 0, but the archive lists 0"
    And the manifest has no table of plugin steps

  Scenario: An append that reuses a blob a missing plugin made says it wasn't read back
    Given an archive whose prepped content keeps "the prepped stream" in a blob a plugin codec made
    When I append "copy.txt" holding "the prepped stream"
    Then the report says "copy.txt" reuses a blob that wasn't read back: "format 1 of 1.3.6.1.4.1.49974.1.0.1.2.2.1.1 made its blob, and this writer has no plugins"
    Given the reader has plugins that undo every step faithfully
    Then extracting "copy.txt" gives "the prepped stream"

  Scenario: The same bytes under a second path are found, not prepped again
    Given a new archive with prep plugins that work
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I add "copy.zip" holding the same bytes as "a.zip"
    And I finish the new archive
    Then the report counts 1 file found already in the archive
    And the prep plugins prepped 1 file

  Scenario: A read-back the plugins fail stops the archive
    Given a new archive with prep plugins that fail on the read-back
    When I add "a.zip" holding 20000 octets a prep step can shrink
    Then finishing the new archive fails, saying "a plugin failed: gone"

  Scenario: Without prep plugins, a file a step would take is written as before
    Given a new archive with the default options
    When I add "a.zip" holding 20000 octets a prep step can shrink
    And I finish the new archive
    Then "a.zip" has no prep steps
    And the manifest has no table of plugin steps
