Feature: Archive container
  As software that embeds Lysis
  I want to write files into a DER archive and read them back
  So that identical content is stored once and damage is caught

  Scenario: Writing and reading back files
    Given a new archive using "SHA-2-256"
    When I add the file "a.txt" containing "hello"
    And I add the file "b.txt" containing "hello"
    And I add the file "c.txt" containing "world"
    And I finish the archive
    Then the archive lists 3 files
    And the archive stores 2 blobs
    And reading "a.txt" gives "hello"
    And reading "c.txt" gives "world"

  Scenario: Appending to an archive
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    Then reading "a.txt" gives "one"
    And reading "b.txt" gives "two"
    And the bytes written before the append are unchanged

  Scenario: A damaged payload is caught
    Given an archive holding "a.txt" containing "precious"
    When one byte of the stored "precious" is changed
    Then reading "a.txt" fails with a digest mismatch

  Scenario Outline: Every supported hash
    Given a new archive using "<hash>"
    When I add the file "a.txt" containing "hello"
    And I finish the archive
    Then the header names "<hash>"
    And reading "a.txt" gives "hello"

    Examples:
      | hash      |
      | SHA-2-256 |
      | SHA-2-384 |
      | SHA-2-512 |
      | SHA-3-256 |
      | SHA-3-384 |
      | SHA-3-512 |
