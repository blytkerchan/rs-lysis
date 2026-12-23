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
    And extracting "big.txt" with an xz memory limit of 1 MiB fails, saying "memory"

  Scenario: A limit above its ceiling is refused
    When I try to open an archive with a zstd window limit of 2^32
    Then opening fails, saying "ceiling"
