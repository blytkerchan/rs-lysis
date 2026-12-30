Feature: Chunk settings on the command line and in the config file
  As someone who archives large files that share most of their bytes
  I want to set how files are cut into chunks, or turn it off
  So that shared runs are stored once, at sizes that suit my files

  Background:
    Given a folder "in" holding "a.bin" with 1048576 random bytes and "b.bin", a copy of it with 7 octets inserted at 524288

  Scenario: Files under the default threshold are not cut
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    And the output doesn't mention "chunks"

  Scenario: The chunk flags cut smaller files, and shared chunks are stored once
    When I run lysis with "create --no-config --chunk-threshold 64KiB --chunk-min 16KiB --chunk-avg 32KiB --chunk-max 256KiB -o out.lys in"
    Then it succeeds
    And the output mentions "chunks stored"
    And the output mentions "reused"
    And the archive holds the shared bytes once, give or take 2 largest chunks
    When I run lysis with "extract --no-config -C back out.lys"
    Then it succeeds
    And "back/in/b.bin" holds the same bytes as "in/b.bin"

  Scenario: The chunking block of the config file sets the sizes
    Given a config file holding "chunking:\n  threshold: 64KiB\n  min: 16KiB\n  avg: 32KiB\n  max: 256KiB"
    When I run lysis with "create -o out.lys in"
    Then it succeeds
    And the output mentions "chunks stored"
    When I run lysis with "config"
    Then the output mentions "chunking.threshold: 64KiB (config file"
    And the output mentions "chunking.max: 256KiB (config file"
    And the output mentions "chunking.avg: 32KiB (config file"

  Scenario: --no-chunking turns off what the config file turned on
    Given a config file holding "chunking:\n  threshold: 64KiB\n  min: 16KiB\n  avg: 32KiB\n  max: 256KiB"
    When I run lysis with "create --no-chunking -o out.lys in"
    Then it succeeds
    And the output doesn't mention "chunks"
    When I run lysis with "config --no-chunking"
    Then the output mentions "chunking: off (command line)"

  Scenario: The config file can turn chunking off
    Given a config file holding "chunking:\n  enabled: false\n  threshold: 64KiB"
    When I run lysis with "create -o out.lys in"
    Then it succeeds
    And the output doesn't mention "chunks"

  Scenario: A chunk flag turns on what the config file turned off
    Given a config file holding "chunking:\n  enabled: false"
    When I run lysis with "create --chunk-threshold 64KiB --chunk-min 16KiB --chunk-avg 32KiB --chunk-max 256KiB -o out.lys in"
    Then it succeeds
    And the output mentions "chunks stored"

  Scenario: --no-chunking with a chunk flag is refused
    When I run lysis with "create --no-config --no-chunking --chunk-min 16KiB -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "--no-chunking"

  Scenario: A refused size names every chunk size and where it came from
    When I run lysis with "create --no-config --chunk-min 32KiB -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "chunking.min: 32KiB (command line)"
    And the error output mentions "chunking.max: 4MiB (default)"

  Scenario: lysis config shows the default chunk settings
    When I run lysis with "config --no-config"
    Then it succeeds
    And the output mentions "chunking: on (default)"
    And the output mentions "chunking.threshold: 4MiB (default)"
    And the output mentions "chunking.min: 256KiB (default)"
    And the output mentions "chunking.avg: 1MiB (default)"
    And the output mentions "chunking.max: 4MiB (default)"

  Scenario Outline: Chunk sizes the chunker can't take are refused
    When I run lysis with "create --no-config <flags> -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "<message>"
    And "out.lys" doesn't exist

    Examples:
      | flags                                         | message                                  |
      | --chunk-threshold 0                           | threshold must be at least 1 octet       |
      | --chunk-min 32                                | smallest chunk must be 64 octets         |
      | --chunk-min 16KiB --chunk-avg 8KiB            | min <= avg <= max                        |
      | --chunk-max 32MiB                             | largest chunk must be 1 KiB to 16 MiB    |
      | --chunk-min 4097 --chunk-avg 8KiB             | chunk sizes must be even                 |
      | --chunk-min 64 --chunk-avg 256 --chunk-max 1MiB | at most 64 times the smallest          |
      | --chunk-min lots                              | chunk-min                                |

  Scenario: An unknown key in the chunking block is refused, with its line
    Given a config file holding "jobs: 1\nchunking:\n  thresold: 64KiB"
    When I run lysis with "create -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "config.yml"
    And the error output mentions "line 3"
