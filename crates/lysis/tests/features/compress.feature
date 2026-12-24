Feature: The smallest codec for each file
  As software that embeds Lysis
  I want each file compressed with every allowed codec and the smallest kept
  So that the archive is as small as it can be and always restores exactly

  Scenario: A compressible file is kept with a codec that makes it smaller
    Given a new archive with the default options
    When I add "notes.txt" holding 65536 bytes of repeated text
    And I finish the new archive
    Then "notes.txt" is kept with a codec other than "stored"
    And the payload for "notes.txt" is smaller than 65536 bytes
    And extracting "notes.txt" gives back what was added

  Scenario: Random bytes are kept as they are
    Given a new archive with the default options
    When I add "noise.bin" holding 4096 random bytes
    And I finish the new archive
    Then "noise.bin" is kept with the codec "stored"
    And extracting "noise.bin" gives back what was added

  Scenario: Excluded codecs are never tried
    Given a new archive excluding "zstd, xz"
    When I add "notes.txt" holding 65536 bytes of repeated text
    And I finish the new archive
    Then "notes.txt" is kept with the codec "stored"
    And the report tried only "stored" for "notes.txt"

  Scenario: Stored can't be excluded
    When I try to start an archive excluding "stored"
    Then starting the archive fails, saying "stored can't be excluded"

  Scenario: A file added twice under two names is compressed once
    Given a new archive with the default options
    When I add "a.txt" holding 65536 bytes of repeated text
    And I add "copy/a.txt" holding the same bytes as "a.txt"
    And I finish the new archive
    Then the archive holds 1 content for 2 files
    And the report counts 1 file found already in the archive
    And extracting "copy/a.txt" gives back what was added

  Scenario: An append doesn't compress again what the archive already holds
    Given an archive written with "a.txt" holding 65536 bytes of repeated text
    When I append "b.txt" holding the same bytes as "a.txt"
    Then the archive holds 1 content for 2 files
    And the report counts 1 file found already in the archive
    And extracting "b.txt" gives back what was added

  Scenario: The codec's exact version and parameters are recorded
    Given a new archive with the default options
    When I add "notes.txt" holding 65536 bytes of repeated text
    And I finish the new archive
    Then the codec of "notes.txt" names its library and version
    And the codec of "notes.txt" records its level and window

  Scenario: The finished archive is checked the way extract reads it
    Given a new archive with the default options
    When I add "notes.txt" holding 65536 bytes of repeated text
    And I add "noise.bin" holding 4096 random bytes
    And I finish the new archive
    Then the report says every content was checked after writing
    And verifying the archive succeeds

  Scenario: A damaged compressed payload is caught
    Given an archive written with "a.txt" holding 65536 bytes of repeated text
    When one byte in the middle of the payload for "a.txt" is changed
    Then extracting "a.txt" fails, saying "digest mismatch"
    And verifying the archive fails, saying "digest mismatch"

  Scenario Outline: An experimental codec must win by the margin
    Given the best stable candidate is <stable> bytes and the best experimental one <experimental> bytes
    When the winner is picked with a margin of <margin>%
    Then the <winner> candidate wins

    Examples:
      | stable | experimental | margin | winner       |
      | 1000   | 900          | 10     | experimental |
      | 1000   | 901          | 10     | stable       |
      | 1000   | 999          | 0      | experimental |
      | 1000   | 1000         | 0      | experimental |
      | 1000   | 1            | 100    | stable       |
