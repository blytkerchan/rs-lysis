Feature: The chain of manifests
  As software that opens archives from anywhere
  I want each manifest after the first to point at the one it supersedes
  So that a removed or reordered append can be found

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

  Scenario: A previous manifest that skips an append is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And I append the file "c.txt" containing "three"
    And the newest manifest's previous manifest is set to the first manifest
    Then checking the chain of manifests fails, saying "doesn't point at the manifest before it"

  Scenario: A previous manifest that isn't a manifest record is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest's previous manifest is set to the first blob
    Then opening the archive fails, saying "expected Manifest"

  Scenario: An older manifest with a changed header digest is refused by the chain check
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the first manifest's header digest is changed and its trailer rewritten to match
    Then opening the archive succeeds
    And checking the chain of manifests fails, saying "header digest"
