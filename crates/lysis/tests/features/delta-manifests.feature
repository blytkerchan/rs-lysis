Feature: Delta manifests
  As someone who appends to an archive again and again
  I want each append to record only what it changed
  So that an append costs what it adds, and a file can be taken away

  A manifest is a delta over the one its `previous` points at, and the
  first is a delta over an empty archive. A reader walks the chain back to
  the first manifest and applies the deltas in order.

  # What an append writes

  Scenario: An append lists only what it adds
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    Then the newest delta lists 1 file, 1 content and 1 blob
    And the archive lists 2 files
    And reading "a.txt" gives "one"
    And reading "b.txt" gives "two"

  Scenario: A file added again unchanged isn't listed again
    Given an archive holding "a.txt" containing "one"
    When I append the file "a.txt" containing "one"
    Then the newest delta lists 0 files, 0 contents and 0 blobs
    And the archive lists 1 file

  Scenario: A file added again with other bytes replaces it
    Given an archive holding "a.txt" containing "one"
    When I append the file "a.txt" containing "uno"
    Then the newest delta lists 1 file, 1 content and 1 blob
    And the archive lists 1 file
    And reading "a.txt" gives "uno"

  Scenario: A new file whose bytes the chain already holds points at the old content
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "one"
    Then the newest delta lists 1 file, 0 contents and 0 blobs
    And reading "b.txt" gives "one"

  Scenario: A file removed in a delta is gone from the archive
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And I append a delta that removes "a.txt"
    Then the archive lists 1 file
    And the archive doesn't list "a.txt"
    And reading "b.txt" gives "two"

  Scenario: A removed file can be added back, and its bytes aren't stored again
    Given an archive holding "a.txt" containing "one"
    When I append a delta that removes "a.txt"
    And I append the file "a.txt" containing "one"
    Then the newest delta lists 1 file, 0 contents and 0 blobs
    And reading "a.txt" gives "one"

  Scenario: The history shows what each append changed
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And I append the file "a.txt" containing "uno"
    And I append a delta that removes "b.txt"
    Then the history has 4 appends
    And append 1 of the history adds "a.txt"
    And append 2 of the history adds "b.txt"
    And append 3 of the history replaces "a.txt"
    And append 4 of the history removes "b.txt"

  Scenario: A manifest that repeats every entry of the one before it reads the same
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest repeats every entry of the manifest before it
    Then the archive lists 2 files
    And reading "a.txt" gives "one"
    And checking the chain of manifests succeeds with 2 manifests

  # What a reader refuses

  Scenario: A delta that removes a path the archive doesn't hold is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest also removes "c.txt"
    Then opening the archive fails, saying "removes a path the archive doesn't hold"

  Scenario: A delta that adds and removes the same path is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest also removes "b.txt"
    Then opening the archive fails, saying "both adds and removes"

  Scenario: Removed paths out of order are refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And I append the file "c.txt" containing "three"
    And the newest manifest also removes "b.txt" and then "a.txt"
    Then opening the archive fails, saying "removed paths are not sorted and unique"

  Scenario: A blob listed again at another offset is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest lists an older blob again at another offset
    Then opening the archive fails, saying "lists a blob again at another offset"

  Scenario: A content listed again with other fields is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest lists an older content again with another size
    Then opening the archive fails, saying "lists a content again, changed"

  Scenario: A file whose content no manifest of the chain lists is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest lists "c.txt" with a content no manifest lists
    Then opening the archive fails, saying "refers to a content the archive doesn't list"

  Scenario: The manifests of a chain count together against the manifest limit
    Given an archive holding 40 small files
    When I append 40 more small files
    Then opening the archive with a manifest limit just above the newest manifest fails, saying "the manifests are too large"

  Scenario: A delta that puts a file under another file is refused
    Given an archive holding "a" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest also lists "a/b.txt" with the content of "b.txt"
    Then opening the archive fails, saying "leaves both a file"

  Scenario: An append can't put a file under another file
    Given an archive holding "a" containing "one"
    When I try to append the file "a/b.txt" containing "two"
    Then it fails, saying "would have both a file"

  Scenario: An append can't put a file where a folder is
    Given an archive holding "a/b.txt" containing "one"
    When I try to append the file "a" containing "two"
    Then it fails, saying "would have both a file"

  Scenario: A chain of more manifests than the limit is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And I append the file "c.txt" containing "three"
    Then opening the archive with a limit of 2 manifests fails, saying "max-manifests"
    And opening the archive with a limit of 3 manifests succeeds

  Scenario: A single older manifest over the limit is named
    Given an archive holding 80 small files
    When I append 40 more small files
    Then opening the archive with a manifest limit just above the newest manifest fails, saying "is too large"

  Scenario: A file can take the place of a folder that was removed
    Given an archive holding "a/b.txt" containing "one"
    When I append a delta that removes "a/b.txt"
    And I append the file "a" containing "two"
    Then the archive lists 1 file
    And reading "a" gives "two"

  Scenario: A folder can take the place of a file that was removed
    Given an archive holding "a" containing "one"
    When I append a delta that removes "a"
    And I append the file "a/b.txt" containing "two"
    Then the archive lists 1 file
    And reading "a/b.txt" gives "two"
