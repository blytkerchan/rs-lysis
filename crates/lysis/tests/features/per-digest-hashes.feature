Feature: A hash per digest
  As software that appends to archives written by other builds
  I want each blob, content and file digest to name its own hash
  So that an append with another hash doesn't need the whole archive rewritten

  Scenario: An append may use another hash than the header's
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two" using "SHA-3-512"
    Then reading "a.txt" gives "one"
    And reading "b.txt" gives "two"
    And the archive uses the hashes "SHA-2-256, SHA-3-512"

  Scenario: The same content under two hashes is stored twice
    Given an archive holding "a.txt" containing "same"
    When I append the file "b.txt" containing "same" using "SHA-3-256"
    Then the archive stores 2 blobs
    And reading "b.txt" gives "same"

  Scenario: Digests with the same octets under different hashes never match
    Given a new archive using "SHA-2-256"
    When I add the file "a.txt" containing "x"
    And I try to add a file entry naming that content's octets under "SHA-3-256"
    Then it fails, saying "no content"

  Scenario: A digest of the wrong length for its hash is refused
    Given an archive holding "a.txt" containing "one"
    When a manifest blob key is cut to 31 octets
    Then opening the archive fails, saying "wrong length"
