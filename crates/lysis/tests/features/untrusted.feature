Feature: Untrusted archives
  As software that opens archives from anywhere
  I want malformed or hostile archives refused with an error
  So that a bad file can't crash the reader, exhaust its memory or escape its folder

  Scenario: A record length that wraps around is refused
    Given an archive holding "a.txt" containing "one"
    When a record claiming almost 2^64 octets is inserted after the header
    Then listing the records fails, saying "runs past the end"

  Scenario: A manifest that claims more octets than the file holds is refused
    Given an archive holding "a.txt" containing "one"
    When the manifest's length is changed to 1000000
    Then opening the archive fails, saying "doesn't end where the trailer starts"

  Scenario Outline: Paths that could leave the extraction folder are refused
    Given a new archive using "SHA-2-256"
    When I try to add the file "<path>" containing "x"
    Then it fails, saying "unsafe path"

    Examples:
      | path        |
      | ../x        |
      | a/../b      |
      | /etc/passwd |
      | a//b        |
      | ./a         |
      | a/          |
      | a\\b        |
      | C:/x        |
      | é          |

  Scenario: An archive whose manifest lists an unsafe path is refused
    Given an archive whose manifest lists the path "../x"
    Then opening the archive fails, saying "unsafe path"

  Scenario: A writer that failed refuses further work
    Given a new archive using "SHA-2-256"
    When writing a blob fails because its source changes while it is copied
    And I try to add the file "b.txt" containing "two"
    Then it fails, saying "failed earlier"
    And finishing the archive fails, saying "failed earlier"

  Scenario: A stored blob must hold exactly the bytes its key names
    Given a new archive using "SHA-2-256"
    When I try to store "hello" under the key of "goodbye"
    Then it fails, saying "key doesn't match"
