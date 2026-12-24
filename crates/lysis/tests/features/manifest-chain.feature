Feature: The chain of manifests
  As software that opens archives from anywhere
  I want each manifest after the first to point at the one it supersedes, and carry its digest
  So that a removed, reordered or changed append can be found

  Scenario: The first manifest has no previous manifest
    Given an archive holding "a.txt" containing "one"
    Then the manifest has no previous manifest
    And checking the chain of manifests succeeds with 1 manifest

  Scenario: Each append links the manifest before it
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And I append the file "c.txt" containing "three"
    Then checking the chain of manifests succeeds with 3 manifests

  Scenario: A manifest after the first without a previous manifest is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest's previous manifest is removed
    Then checking the chain of manifests fails, saying "no previous manifest"

  Scenario: A previous manifest that skips an append is refused when the archive is opened
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And I append the file "c.txt" containing "three"
    And the newest manifest's previous manifest is set to the first manifest
    Then opening the archive fails, saying "doesn't point at the manifest before it"

  Scenario: Opening an archive reads past the last append's blobs to its previous manifest
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And I append the file "c.txt" containing "three"
    And I append the file "d.txt" containing "four"
    Then opening the archive succeeds
    And checking the chain of manifests succeeds with 4 manifests

  Scenario: A previous manifest that isn't a manifest record is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest's previous manifest is set to the first blob
    Then opening the archive fails, saying "expected Manifest"

  Scenario: An older manifest changed and resealed is caught by the next one's digest of it
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the first manifest's header digest is changed and its trailer rewritten to match
    Then opening the archive fails, saying "the previous manifest's digest doesn't match"

  Scenario: An older manifest with a changed header digest is refused by the chain check
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the first manifest's header digest is changed and its trailer rewritten to match
    And the newest manifest's previous digest is rewritten to match
    Then opening the archive succeeds
    And checking the chain of manifests fails, saying "header digest"

  Scenario: Each append names the digest of the manifest before it
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    Then the newest manifest's previous digest is the digest of the first manifest's record
    And the first manifest has no previous digest

  Scenario: A manifest after the first without a previous digest is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest's previous digest is removed
    Then opening the archive fails, saying "names a previous manifest but not its digest"

  Scenario: A first manifest with a previous digest is refused
    Given an archive holding "a.txt" containing "one"
    When the newest manifest is given a previous digest
    Then opening the archive fails, saying "a previous digest but no previous manifest"

  Scenario: A previous digest that doesn't match is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And one byte of the newest manifest's previous digest is changed
    Then opening the archive fails, saying "the previous manifest's digest doesn't match"

  Scenario: A previous digest under another hash than the header's is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest's previous digest is taken with "SHA-3-256"
    Then opening the archive fails, saying "previous digest"
