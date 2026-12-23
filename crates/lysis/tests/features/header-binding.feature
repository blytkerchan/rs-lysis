Feature: The manifest binds the header
  As software that opens archives from anywhere
  I want every manifest to carry the digest of the archive header
  So that a header swapped or edited after writing is caught

  Scenario: A new archive's manifest carries the header digest
    Given a new archive using "SHA-3-384"
    When I add the file "a.txt" containing "hello"
    And I finish the archive
    Then the manifest's header digest is the "SHA-3-384" digest of the header

  Scenario: An append carries the header digest forward
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    Then the manifest's header digest is the "SHA-2-256" digest of the header

  Scenario: A changed header is refused
    Given an archive holding "a.txt" containing "one"
    When the header's tool string is changed to one of the same length
    Then opening the archive fails, saying "header digest"

  Scenario: A header digest made with another hash than the header's is refused
    Given an archive holding "a.txt" containing "one"
    When the manifest's header digest is rewritten with "SHA-3-256"
    Then opening the archive fails, saying "header's hash"
