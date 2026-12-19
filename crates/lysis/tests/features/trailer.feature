Feature: Finding the directory from the end of the file
  As software that reads large Lysis archives
  I want to find the manifest from the last few bytes of the file
  So that opening an archive never means reading through its blobs

  Scenario: The trailer is found from its own last two octets
    Given an archive holding "a.txt" containing "hello"
    When I read only the trailer
    Then the trailer points at the manifest
    And no more than 2 bytes plus the trailer were read

  Scenario Outline: A truncated archive is reported at once
    Given an archive holding "a.txt" with <size> bytes
    When the last byte of the archive is cut off
    Then opening the archive fails because it has no valid trailer

    Examples:
      | size  |
      | 5     |
      | 2000  |
      | 70000 |

  Scenario: A damaged trailer is caught by its checksum
    Given an archive holding "a.txt" containing "hello"
    When one byte of the trailer's manifest offset is changed
    Then opening the archive fails with a trailer checksum mismatch
