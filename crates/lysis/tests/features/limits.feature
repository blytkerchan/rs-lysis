Feature: Reader limits on compressed payloads
  As software that opens archives from anywhere
  I want a payload refused when decoding it would need more memory than I allow
  So that a hostile archive can't exhaust memory while it is read

  Scenario: A zstd payload whose window exceeds the reader's limit is refused
    Given a new archive excluding "xz"
    When I add "big.txt" holding 2097152 bytes of repeated text
    And I finish the new archive
    Then "big.txt" is kept with the codec "zstd"
    And extracting "big.txt" with a zstd window limit of 2^20 fails, saying "window"

  Scenario: An xz payload whose dictionary exceeds the reader's limit is refused
    Given a new archive excluding "zstd"
    When I add "big.txt" holding 2097152 bytes of repeated text
    And I finish the new archive
    Then "big.txt" is kept with the codec "xz"
    And extracting "big.txt" with an xz memory limit of 2 MiB fails, saying "memory"

  Scenario: A limit above its ceiling is refused
    When I try to open an archive with a zstd window limit of 2^32
    Then opening fails, saying "ceiling"

  Scenario: A limit below its floor is refused, never taken as no limit
    When I try to open an archive with a zstd window limit of 2^0
    Then opening fails, saying "floor"

  Scenario: A content whose parts decode to more than its size is refused before decoding
    Given an archive whose 1-byte content names the same compressed blob 1000 times
    Then extracting "bomb" fails, saying "add up to more than its size"
    And verifying the archive fails, saying "add up to more than its size"
