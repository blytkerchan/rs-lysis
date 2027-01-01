Feature: Folders
  As someone backing up a folder tree
  I want every folder kept in the archive, with its metadata
  So that extract gives back the same tree, empty folders included

  Every folder can have an entry of its own, empty or not, with its
  times, owner, mode and attributes. A folder is empty when no entry lies
  under it. Nothing may lie under a file or a link.

  Scenario: An empty folder is kept beside the files
    Given an archive holding the file "a.txt" and the empty folder "e"
    Then the archive lists the folder "e"
    And the archive lists 1 file

  Scenario: Adding a file under a folder keeps the folder's entry
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "e/x.txt" containing "x"
    Then the archive lists the folder "e"
    And append 2 of the history adds "e/x.txt"
    And append 2 of the history doesn't mention "e"

  Scenario: An empty folder can be removed
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I remove "e" in an append
    Then the archive lists no empty folders
    And the archive lists only "a.txt"

  Scenario: An empty folder can be renamed
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I rename "e" to "f/g" in an append
    Then the archive lists the folder "f/g"

  Scenario: One append that lists a path as both a file and a folder is refused
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the empty folder "b.txt"
    Then opening the archive fails, saying "both a file"

  Scenario: An empty folder can take a file's place, and a file a folder's
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the empty folder "a.txt" and the file "e" containing "x"
    Then the archive lists the folder "a.txt"
    And append 2 of the history replaces "a.txt"
    And append 2 of the history replaces "e"

  Scenario: A folder entry over another one is kept
    Given an archive holding the file "a.txt" and the empty folder "e/f"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the empty folder "e"
    Then the archive lists the folders "e" and "e/f"

  Scenario: A file added under a folder entry is kept with it
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists "e/c.txt" with the content of "b.txt"
    Then the archive lists the folder "e"
    And the archive lists 3 files

  Scenario: A folder under a file is refused
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the empty folder "b.txt/f"
    Then opening the archive fails, saying 'both a file "b.txt" and "b.txt/f" under it'

  Scenario: A folder with things under it keeps its metadata
    Given a folder on disk holding "sub/a.txt", whose folder "sub" has the mode 0o750
    When I collect and archive it
    Then the folder "sub" is listed with the mode 0o750

  Scenario: Empty folder entries out of order are refused
    Given an archive holding the file "a.txt" and the empty folder "e"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the empty folders "g" and then "f"
    Then opening the archive fails, saying "folders are not sorted"

  Scenario: A file laid over an empty folder entry from an older append is refused
    Given an archive holding the file "a.txt" and the empty folder "e/f"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists "e" with the content of "b.txt"
    Then opening the archive fails, saying 'both a file "e" and "e/f" under it'
