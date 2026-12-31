Feature: Symbolic links
  As someone backing up a folder tree
  I want links inside the tree kept as links
  So that extract gives back the same tree, and never a link out of it

  A link is stored with its target text, never followed. Its target may
  climb with ".." only at its start, before any name, and never above the
  archive's root; after that it only goes down, through the archive's own
  entries and links. So it stays inside on any system, whether or not it
  folds case, and whether it reads ".." before or after it follows a link.
  An absolute target, a ".." after a name, a ".." that rises above the
  root, or more than max-link-hops links on the way is refused. No entry
  may lie under a link.

  Scenario: A link inside the archive is kept
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    Then the archive lists the link "l" to "a.txt"
    And the archive lists 1 file

  Scenario: A link's target is resolved through the links on its way
    Given an archive holding the file "d/e/f.txt" and the link "a" to "d/e"
    When I append the link "b" to "a/f.txt"
    Then the archive lists the link "b" to "a/f.txt"

  Scenario: A link whose target names nothing is kept
    Given an archive holding the file "a.txt" and the link "l" to "nothing/here"
    Then the archive lists the link "l" to "nothing/here"

  Scenario: A link that rises above the archive's root is refused by the writer
    Given a new archive using "SHA-2-256"
    When I add the link "d/l" to "../../x"
    Then finishing the archive fails, saying "outside the archive"

  Scenario Outline: A malformed link target is refused by the writer
    Given a new archive using "SHA-2-256"
    When I try to add the link "d/l" to "<target>"
    Then it fails, saying "<why>"

    Examples:
      | target       | why                    |
      | /etc/passwd  | it is absolute         |
      | a\\b         | a backslash            |
      | a//b         | an empty component     |
      | a/../b       | '..' after a name      |
      | ./d/../b     | '..' after a name      |

  Scenario: A link that leads out of the archive is refused when opened
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the link "m" to "../a.txt"
    Then opening the archive fails, saying "outside the archive"

  Scenario: Links that lead to each other are refused when opened
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the link "p" to "q"
    And the newest manifest also lists the link "q" to "p"
    Then opening the archive fails, saying "more than 40 links"

  Scenario: A ".." after a name is refused when opened
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the link "m" to "l/../a.txt"
    Then opening the archive fails, saying "'..' after a name"

  Scenario: Removing a link that another one goes through leaves the other dangling
    Given an archive holding the file "d/e/f.txt" and the link "a" to "d/e"
    When I append the link "b" to "a/f.txt"
    And I remove "a" in an append
    Then the archive lists the link "b" to "a/f.txt"

  Scenario: Nothing may lie under a link
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I try to append the file "l/x.txt" containing "x"
    Then it fails, saying "under the link"

  Scenario: A file under a link from an older append is refused when opened
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists "l/x.txt" with the content of "b.txt"
    Then opening the archive fails, saying "under the link"

  Scenario: One append that lists a path as both a file and a link is refused
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "b.txt" containing "b"
    And the newest manifest also lists the link "b.txt" to "a.txt"
    Then opening the archive fails, saying "both a file and a link"

  Scenario: A link can be renamed, and keeps its target text
    Given an archive holding the file "a.txt" and the link "d/l" to "../a.txt"
    When I rename "d" to "e" in an append
    Then the archive lists the link "e/l" to "../a.txt"

  Scenario: A rename that would make a link lead out of the archive is refused
    Given an archive holding the file "a.txt" and the link "d/l" to "../a.txt"
    When I try to rename "d/l" to "l" in an append
    Then it fails, saying "outside the archive"

  Scenario: A link can be removed, and a file can take its place
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I append the file "l" containing "now a file"
    Then the archive lists no links
    And append 2 of the history replaces "l"

  Scenario: A link's removal is in the history
    Given an archive holding the file "a.txt" and the link "l" to "a.txt"
    When I remove "l" in an append
    Then the archive lists no links
    And append 2 of the history removes "l"
