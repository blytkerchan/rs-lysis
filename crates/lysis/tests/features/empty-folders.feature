Feature: Empty folders
  As someone backing up a folder tree
  I want empty folders kept in the archive
  So that extract gives back the same tree, empty folders included

  A folder with nothing under it gets an entry of its own. Such entries
  are leaves: no file or other entry may lie under one.

  Scenario: An empty folder is kept beside the files
    Given an archive holding the file "a.txt" and the empty folder "e"
    Then the archive lists the empty folder "e"
    And the archive lists 1 file

  Scenario: Adding a file under an empty folder takes its entry away
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "e/x.txt" containing "x"
    Then the archive lists no empty folders
    And append 2 of the history removes "e"
    And append 2 of the history adds "e/x.txt"

  Scenario: An empty folder can be removed
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I remove "e" in an append
    Then the archive lists no empty folders
    And the archive lists only "a.txt"

  Scenario: An empty folder can be renamed
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I rename "e" to "f/g" in an append
    Then the archive lists the empty folder "f/g"

  Scenario: One append that lists a path as both a file and an empty folder is refused
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the empty folder "b.txt"
    Then opening the archive fails, saying "both a file"

  Scenario: An empty folder can take a file's place, and a file a folder's
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the empty folder "a.txt" and the file "e" containing "x"
    Then the archive lists the empty folder "a.txt"
    And append 2 of the history replaces "a.txt"
    And append 2 of the history replaces "e"

  Scenario: An empty folder entry over another one is refused
    Given an archive holding the file "a.txt" and the empty folder "e/f"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the empty folder "e"
    Then opening the archive fails, saying "isn't empty"

  Scenario: A file added under an empty folder entry that stays is refused
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists "e/c.txt" with the content of "b.txt"
    Then opening the archive fails, saying "isn't empty"

  Scenario: Empty folder entries out of order are refused
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the empty folders "g" and then "f"
    Then opening the archive fails, saying "empty folders are not sorted"

  Scenario: A file laid over an empty folder entry from an older append is refused
    Given an archive holding the file "a.txt" and the empty folder "e/f"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists "e" with the content of "b.txt"
    Then opening the archive fails, saying 'both a file "e" and "e/f" under it'
