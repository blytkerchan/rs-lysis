Feature: Hard links in the archive
  As someone reading an archive that records hard links
  I want every link group checked before anything is extracted
  So that a group can't join files with different contents

  A file entry may carry linkGroup [1], a number from 1 up. Every file
  of a group, across the whole chain, must name the same content and the
  same metadata. An append that lists a group gives it a new number; one
that finds the group as the archive holds it leaves it out, as it leaves
out any file that didn't change.

  Scenario: Two names of one file share a link group
    Given a folder on disk holding "d/a.txt" and its hard link "d/b.txt"
    When I collect and archive it
    Then the archive lists "d/a.txt" and "d/b.txt" in one link group

  Scenario: A link group whose files name different contents is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "two"
    And the newest manifest puts "b.txt" in the link group of "a.txt"
    Then opening the archive fails, saying "a link group joins files with different contents"

  Scenario: A link group whose files have different metadata is refused
    Given an archive holding "a.txt" containing "one"
    When I append the file "b.txt" containing "one" with the mode 0o600
    And the newest manifest puts "b.txt" in the link group of "a.txt"
    Then opening the archive fails, saying "a link group joins files with different metadata"

  Scenario: Link group 0 is refused
    Given an archive holding "a.txt" containing "one"
    When the newest manifest puts "a.txt" in the link group 0
    Then opening the archive fails, saying "link group"

  Scenario: An append that finds a group as the archive holds it leaves it out
    Given a folder on disk holding "d/a.txt" and its hard link "d/b.txt"
    When I collect and archive it
    And I collect and append it again
    Then the newest manifest lists no files

  Scenario: An append that adds a name gives the group a new number
    Given a folder on disk holding "d/a.txt" and its hard link "d/b.txt"
    When I collect and archive it
    And I make "d/c.txt" a hard link to "d/a.txt" on disk
    And I collect and append it again
    Then the newest manifest lists "d/a.txt", "d/b.txt" and "d/c.txt" in a link group the first manifest doesn't use
