Feature: Compressed manifests
  As someone keeping many versions of a large tree in one archive
  I want every manifest compressed
  So that the list of paths and metadata costs little room

  Every manifest record holds one zstd frame of the manifest's DER, at the
  writer's manifest-zstd-level (19 by default), and an encrypted archive
  seals that frame. The reader decodes it within max-manifest: each
  manifest, and the whole chain's manifests together, may decode to no
  more than max-manifest. The frame must say how much it holds and take no
  more room than zstd needs for that, and anything after it is refused.

  Scenario: A manifest is stored as a zstd frame smaller than its DER
    Given an archive holding 200 files named like "photos/2026/IMG_0001.jpg"
    Then the newest manifest record holds a zstd frame
    And the newest manifest record is smaller than the manifest's DER

  Scenario: An encrypted archive seals the compressed manifest
    Given an encrypted archive holding 200 files named like "photos/2026/IMG_0001.jpg"
    Then the sealed manifest is smaller than the manifest's DER

  Scenario: The level is the writer's choice and the reader needs no setting
    Given an archive holding 200 files named like "photos/2026/IMG_0001.jpg", written at manifest level 1
    Then the archive opens and lists 200 files

  Scenario: A manifest record that holds the DER itself is refused
    Given an archive holding "a.txt" containing "hello"
    When the newest manifest record is replaced by its DER, with a trailer that matches
    Then opening the archive fails, saying "the manifest doesn't decode"

  Scenario: A manifest record whose octets aren't a zstd frame is refused
    Given an archive holding "a.txt" containing "hello"
    When the newest manifest record holds its DER as its octets, with a trailer that matches
    Then opening the archive fails, saying "doesn't say how large it is"

  Scenario: Octets after the manifest's frame are refused
    Given an archive holding "a.txt" containing "hello"
    When the newest manifest record gets 3 octets after its frame, with a trailer that matches
    Then opening the archive fails, saying "octets after the manifest"

  Scenario: A manifest that decodes past max-manifest is refused
    Given an archive holding 200 files named like "photos/2026/IMG_0001.jpg"
    Then opening the archive with max-manifest just under the newest manifest's DER fails, saying "the manifest is too large"

  Scenario: The chain's manifests count together by their decoded size
    Given an archive holding 60 files named like "a/f0001.txt"
    And 2 appends of 60 files named like "b/f0001.txt"
    Then opening the archive with max-manifest just under the chain's decoded size fails, saying "together they pass max-manifest"
    And opening the archive with max-manifest of the chain's decoded size succeeds
