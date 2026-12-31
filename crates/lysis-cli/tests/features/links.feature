@unix
Feature: Symbolic links on the command line
  As someone backing up a folder tree
  I want links inside the tree kept as links, and links out of it followed
  So that the tree I restore is the tree I saved, and nothing points out of it

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: A link inside the tree goes in and comes back out as a link
    Given a link "in/l" to "sub/b.bin"
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    When I run lysis with "list --no-config out.lys"
    Then the output mentions "in/l -> sub/b.bin"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/l" is a link to "sub/b.bin"
    And "restored/in/sub/b.bin" holds the same bytes as "in/sub/b.bin"

  Scenario: A link out of the tree is left out and named when it isn't followed
    Given a link "in/out" to "../../elsewhere"
    And a link "in/abs" to "/etc"
    When I run lysis with "create --no-config --no-follow-links -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/out: it leads out of the archive"
    And the error output mentions "skipped in/abs"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/out" doesn't exist
    And "restored/in/abs" doesn't exist

  Scenario: A link out of the tree can be an error
    Given a link "in/out" to "../../elsewhere"
    When I run lysis with "create --no-config --outside-links error -o out.lys in"
    Then it fails with exit code 1
    And the error output mentions "in/out"
    And "out.lys" doesn't exist

  Scenario: Links can be left out on create
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config --inside-links skip -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/l" doesn't exist

  Scenario: Links can be left out on extract
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config --links skip out.lys -C restored"
    Then it succeeds
    And "restored/in/l" doesn't exist
    And "restored/in/a.txt" holds the same bytes as "in/a.txt"

  Scenario: A link is not made over a file that is there
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config -o out.lys in"
    And a folder "restored/in" holding "l" that starts with "a file"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it fails with exit code 1
    And "restored/in/a.txt" doesn't exist

  Scenario: --overwrite replaces a link that is there, without writing through it
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config -o out.lys in"
    And a link "restored/in/l" to "sub/b.bin"
    And I run lysis with "extract --no-config --overwrite out.lys -C restored"
    Then it succeeds
    And "restored/in/l" is a link to "a.txt"

  Scenario: A folder whose only link was left out is kept as an empty folder
    Given a link "in/odd/out" to "/etc"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/odd" is an empty folder

  Scenario: A file that became a link on disk is replaced by --mirror
    When I run lysis with "create --no-config -o out.lys in"
    And "in/a.txt" is deleted
    And a link "in/a.txt" to "sub/b.bin"
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/a.txt" is a link to "sub/b.bin"

  Scenario: A link with ".." after a name is left out and named
    Given a link "in/odd" to "sub/../a.txt"
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/odd"
    And the error output mentions "'..' after a name"

  Scenario: A single link that leads out is nothing to archive
    Given a link "in/out" to "../../elsewhere"
    When I run lysis with "create --no-config --no-follow-links -o out.lys in/out"
    Then it fails with exit code 1
    And the error output mentions "nothing to archive"
    And "out.lys" doesn't exist

  Scenario: The writer uses the hop limit that is set
    Given a link "in/l0" to "l1"
    And a link "in/l1" to "l2"
    And a link "in/l2" to "a.txt"
    When I run lysis with "create --no-config --max-link-hops 1 -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/l0: it goes through more than 1 links"
    When I run lysis with "list --no-config --max-link-hops 1 out.lys"
    Then it succeeds
    And the output mentions "in/l1 -> l2"

  Scenario: --inside-links skip keeps a folder whose only entry was a link
    Given a link "in/odd/l" to "../a.txt"
    When I run lysis with "create --no-config --inside-links skip -o out.lys in"
    And I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/odd" is an empty folder

  Scenario: --mirror removes a link that is now left out
    Given a link "in/l" to "a.txt"
    When I run lysis with "create --no-config -o out.lys in"
    And "in/l" is deleted
    And a link "in/l" to "/etc"
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/l" doesn't exist

  Scenario: --mirror removes a link that another one goes through
    Given a link "in/d" to "sub"
    And a link "in/l" to "d/b.bin"
    When I run lysis with "create --no-config -o out.lys in"
    And "in/d" is deleted
    And I run lysis with "append --no-config --mirror out.lys in"
    Then it succeeds
    And the error output mentions "in/l: the link leads to nothing in the archive"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/l" is a link to "d/b.bin"
    And "restored/in/d" doesn't exist

  Scenario: A link is not made through a link already in the destination
    Given a link "in/l" to "d/x"
    When I run lysis with "create --no-config -o out.lys in"
    And a link "restored/in/d" to "../.."
    And I run lysis with "extract --no-config out.lys -C restored"
    Then it fails with exit code 1
    And the error output mentions "a link the archive doesn't hold"
    And "restored/in/l" doesn't exist
    And "restored/in/a.txt" doesn't exist

  Scenario: A link out of the tree can be stored as a copy of its file
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a folder "lib" holding "x.txt" that starts with "far away"
    And a link "src/in/out" to "../../lib/x.txt"
    When I run lysis with "create --no-config --outside-links copy -C src -o out.lys in"
    Then it succeeds
    And the error output mentions "copied in/out"
    And the error output mentions "../../lib/x.txt"
    And the output mentions "1 copied from a link"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then it succeeds
    And "restored/in/out" is a file, not a link
    And "restored/in/out" holds the same bytes as "lib/x.txt"

  Scenario: Only a file is copied for a link out of the tree
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a folder "lib" holding "x.txt" that starts with "far away"
    And a link "src/in/far" to "../../lib"
    And a link "src/in/gone" to "/nothing/here"
    When I run lysis with "create --no-config --outside-links copy -C src -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/far: it points to a folder, and only a file is copied"
    And the error output mentions "skipped in/gone: it points to nothing on disk"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/far" doesn't exist
    And "restored/in/gone" doesn't exist

  Scenario: An append can store a copy for a link out of the tree
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a folder "lib" holding "x.txt" that starts with "far away"
    When I run lysis with "create --no-config -C src -o out.lys in"
    And a link "src/in/out" to "../../lib/x.txt"
    And I run lysis with "append --no-config --outside-links copy -C src out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/out" holds the same bytes as "lib/x.txt"

  Scenario: By default a link out of the tree is stored as a copy of its file
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a folder "lib" holding "x.txt" that starts with "far away"
    And a link "src/in/out" to "../../lib/x.txt"
    And a link "src/in/l" to "a.txt"
    When I run lysis with "create --no-config -C src -o out.lys in"
    Then it succeeds
    And the error output mentions "copied in/out"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/out" is a file, not a link
    And "restored/in/l" is a link to "a.txt"

  Scenario: --no-follow-links leaves a link out of the tree out
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a folder "lib" holding "x.txt" that starts with "far away"
    And a link "src/in/out" to "../../lib/x.txt"
    When I run lysis with "create --no-config --no-follow-links -C src -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/out: it leads out of the archive"
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/out" doesn't exist

  Scenario: The config file can turn following links off
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a folder "lib" holding "x.txt" that starts with "far away"
    And a link "src/in/out" to "../../lib/x.txt"
    And a config file holding "outside-links: skip"
    When I run lysis with "create -C src -o out.lys in" and LYSIS_CONFIG naming the config file
    Then it succeeds
    And the error output mentions "skipped in/out"

  Scenario: A link through a link out of the tree stays a link to the copy
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a folder "lib" holding "x.txt" that starts with "far away"
    And a link "src/in/c" to "../../lib/x.txt"
    And a link "src/in/b" to "c"
    When I run lysis with "create --no-config -C src -o out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/c" is a file, not a link
    And "restored/in/b" is a link to "c"

  Scenario: Links out of the tree are copied even when links inside it are left out
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a folder "lib" holding "x.txt" that starts with "far away"
    And a link "src/in/out" to "../../lib/x.txt"
    And a link "src/in/l" to "a.txt"
    When I run lysis with "create --no-config --inside-links skip -C src -o out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config out.lys -C restored"
    Then "restored/in/out" is a file, not a link
    And "restored/in/l" doesn't exist

  Scenario: Only a regular file is copied, never a pipe
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a pipe "lib/fifo"
    And a link "src/in/p" to "../../lib/fifo"
    When I run lysis with "create --no-config -C src -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/p: it points to something that isn't a file"

  Scenario: A link to another computer is never followed
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a link "src/in/net" to "//host/share/x"
    When I run lysis with "create --no-config -C src -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/net: it leads to another computer"

  Scenario: An append doesn't copy the archive into itself
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    When I run lysis with "create --no-config -C src -o out.lys in"
    And a link "src/in/self" to "../../out.lys"
    And I run lysis with "append --no-config -C src out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/self: it points to the archive itself"

  @linux
  Scenario: Nothing under /proc, /sys or /dev is copied
    Given a folder "src/in" holding "a.txt" that starts with "alpha"
    And a link "src/in/env" to "/proc/self/environ"
    When I run lysis with "create --no-config -C src -o out.lys in"
    Then it succeeds
    And the error output mentions "skipped in/env: it points into /proc, /sys or /dev"
