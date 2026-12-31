Feature: Renaming and removing in an archive
  As someone keeping a versioned backup
  I want to rename and remove files and folders in an archive
  So that it matches what I have, without compressing anything again

  A rename or a remove is an append: its delta takes the old paths away
  and, for a rename, adds the new ones, pointing at the same contents.

  Scenario: Removing a folder removes everything under it
    Given an archive holding the files "d/a.txt", "d/e/b.txt", "dx.txt" and "x.txt"
    When I remove "d" in an append
    Then the archive lists only "dx.txt" and "x.txt"

  Scenario: Removing a path the archive doesn't hold is refused
    Given an archive holding the files "a.txt" and "b.txt"
    When I try to remove "c" in an append
    Then it fails, saying "isn't in the archive"

  Scenario: Renaming a file stores nothing again
    Given an archive holding the files "a.txt" and "b.txt"
    When I rename "a.txt" to "c.txt" in an append
    Then the archive lists only "b.txt" and "c.txt"
    And reading "c.txt" gives "a.txt"
    And the newest delta lists 1 file, 0 contents and 0 blobs
    And append 2 of the history removes "a.txt"
    And append 2 of the history adds "c.txt"

  Scenario: Renaming a folder moves everything under it
    Given an archive holding the files "d/a.txt", "d/e/b.txt" and "x.txt"
    When I rename "d" to "f/g" in an append
    Then the archive lists only "f/g/a.txt", "f/g/e/b.txt" and "x.txt"
    And reading "f/g/e/b.txt" gives "d/e/b.txt"

  Scenario: Renaming onto a path that exists is refused
    Given an archive holding the files "a.txt" and "b.txt"
    When I try to rename "a.txt" to "b.txt" in an append
    Then it fails, saying "already exists"

  Scenario: Renaming onto a folder that exists is refused
    Given an archive holding the files "a.txt" and "d/b.txt"
    When I try to rename "a.txt" to "d" in an append
    Then it fails, saying "already exists"

  Scenario: Renaming a folder into itself is refused
    Given an archive holding the files "d/a.txt" and "x.txt"
    When I try to rename "d" to "d/sub" in an append
    Then it fails, saying "into itself"

  Scenario: Renaming under a file is refused
    Given an archive holding the files "a.txt" and "b.txt"
    When I try to rename "a.txt" to "b.txt/a.txt" in an append
    Then it fails, saying "both a file"

  Scenario: Renaming a path the archive doesn't hold is refused
    Given an archive holding the files "a.txt"
    When I try to rename "c.txt" to "d.txt" in an append
    Then it fails, saying "isn't in the archive"

  Scenario: Renaming to a path that leaves the archive is refused
    Given an archive holding the files "a.txt"
    When I try to rename "a.txt" to "../a.txt" in an append
    Then it fails, saying "path"

  Scenario: A failed rename changes nothing
    Given an archive holding the files "a.txt" and "b.txt"
    When I try to rename "a.txt" to "b.txt" in an append and finish it
    Then the archive lists only "a.txt" and "b.txt"
