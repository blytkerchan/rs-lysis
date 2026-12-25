Feature: Running a plugin as a separate program
  Lysis starts a plugin as a child process and talks DER to it over its
  standard input and output. The host checks every answer and holds the
  plugin to its limits; a plugin that breaks the protocol is killed.

  Scenario: A transform and its inverse round-trip through a plugin
    Given the test plugin in mode "good"
    When the host forwards "hello, plugin" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1"
    Then the forward answer has params "x5a"
    And undoing it with format version 1 gives "hello, plugin"
    And the plugin exits cleanly after bye

  Scenario: A time limit too large to count is no limit
    Given the plugin time limit is too large to count
    And the test plugin in mode "good"
    When the host forwards "hello, plugin" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1"
    Then undoing it with format version 1 gives "hello, plugin"
    And the plugin exits cleanly after bye

  Scenario: The plugin's hello says what it offers
    Given the test plugin in mode "good"
    Then the plugin speaks interface version 1
    And the plugin's impl is "lysis-test-plugin 0.0.0"
    And the plugin offers "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" writing format 1 and reading formats 1, 2
    And the plugin shows its impl when it is debugged

  Scenario: A prep plugin says whether it takes a stream
    Given the test plugin in mode "good"
    Then the plugin takes "a.zip" starting with "PK" for "1.3.6.1.4.1.49974.1.0.1.2.99.2.1"
    And the plugin doesn't take "a.txt" starting with "hi" for "1.3.6.1.4.1.49974.1.0.1.2.99.2.1"

  Scenario: A plugin says how much memory undoing needs
    Given the test plugin in mode "good"
    Then undoing "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" format 1 with params "x5a" needs 4096 octets

  Scenario: A plugin may decline to prep a stream
    Given the test plugin in mode "good"
    When the host forwards "decline me" through "1.3.6.1.4.1.49974.1.0.1.2.99.2.1"
    Then the plugin declined

  Scenario: The host sends nothing for a step the plugin doesn't offer
    Given the test plugin in mode "good"
    When the host forwards "data" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.7"
    Then the request fails with "doesn't offer"
    And the plugin exits cleanly after bye

  Scenario: The host sends nothing for a format version the plugin doesn't read
    Given the test plugin in mode "good"
    When the host undoes "data" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" format 3 to 4 octets
    Then the request fails with "doesn't read format 3"
    And the plugin exits cleanly after bye

  Scenario: A plugin's own failure is reported with its message
    Given the test plugin in mode "good"
    When the host forwards "fail" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1"
    Then the request fails with "the plugin failed: asked to fail"

  Scenario Outline: A plugin that breaks the protocol is killed
    Given the test plugin in mode "<mode>"
    When the host undoes "abcdefgh" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" format 1 to 8 octets
    Then the request fails with "<error>"
    And the plugin is no longer running

    Examples:
      | mode       | error                     |
      | overflow   | past its output size      |
      | short      | short of its output size  |
      | wrong-kind | expected an answer        |
      | huge-frame | message of 2097152 octets |
      | garbage    | not DER                   |
      | hang       | timed out                 |
      | exit       | exited                    |

  Scenario Outline: A plugin that answers with the wrong kind of answer is killed
    Given the test plugin in mode "wrong-kind"
    When the host asks the plugin <request>
    Then the request fails with "expected an answer of kind <kind>, got declined"
    And the plugin is no longer running

    Examples:
      | request                                | kind   |
      | whether it takes "a.zip"               | takes  |
      | how much memory undoing needs          | memory |
      | to undo 8 octets                       | start  |

  Scenario: An inverse whose answer carries params is killed
    Given the test plugin in mode "start-params"
    When the host undoes "abcdefgh" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" format 1 to 8 octets
    Then the request fails with "an inverse's start carries params"
    And the plugin is no longer running

  Scenario: A plugin that gives up in the middle of its output stays in step
    Given the test plugin in mode "fail-midway"
    When the host undoes "give up" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" format 1 to 7 octets
    Then the request fails with "the plugin failed: gave up"
    And undoing "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" format 1 with params "x5a" needs 4096 octets
    And the plugin exits cleanly after bye

  Scenario: A plugin's failure to say how much memory it needs is reported
    Given the test plugin in mode "good"
    When the host asks the plugin how much memory undoing with params "fail" needs
    Then the request fails with "the plugin failed: can't say"
    And the plugin exits cleanly after bye

  Scenario Outline: The host refuses to send a request past the protocol's limits
    Given the test plugin in mode "good"
    When the host asks the plugin <request>
    Then the request fails with "past the protocol's limit"
    And the plugin exits cleanly after bye

    Examples:
      | request                                   |
      | whether it takes a stream with a long name  |
      | whether it takes a stream with a long head  |
      | how much memory undoing needs, with long params |
      | to undo 8 octets, with long params        |

  Scenario: A plugin that doesn't exit after bye is killed
    Given the test plugin in mode "stay"
    Then finishing fails with "timed out"

  Scenario: A plugin that fails as it exits after bye is reported
    Given the test plugin in mode "bad-exit"
    Then finishing fails with "after bye"

  Scenario: A plugin that answers before it reads its input is stopped
    Given the test plugin in mode "no-read"
    When the host forwards 200 KiB through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1"
    Then the request fails with "answered before it read all its input"
    And the plugin is no longer running

  Scenario: A process the plugin started that holds its pipes can't hold the host
    Given the sandbox is off
    And the test plugin in mode "escape"
    When the host undoes "abcdefgh" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" format 1 to 8 octets
    Then the request fails with "timed out"
    And the request took at most 6 seconds

  @unix
  Scenario: What the plugin leaves in its process group is killed when it exits
    Given the sandbox is off
    And the test plugin in mode "fork"
    Then the plugin exits cleanly after bye
    And the plugin's child is gone

  Scenario: A forward past its output limit is cut off
    Given the test plugin in mode "overflow"
    When the host forwards "grow" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" with an output limit of 3
    Then the request fails with "past its output limit"
    And the plugin is no longer running

  Scenario Outline: A plugin with a bad hello is refused
    When the test plugin starts in mode "<mode>"
    Then starting fails with "<error>"

    Examples:
      | mode          | error                    |
      | hello-twice   | offers 1.3.6.1.4.1.49974.1.0.1.2.99.1.1 twice |
      | hello-impl    | impl                     |
      | hello-version | interface version 9      |
      | hello-none    | offers nothing           |
      | hello-garbage | hello is not DER         |
      | hello-hang    | timed out                |
      | hello-exit    | exited                   |

  Scenario: What a plugin writes on standard error is shown escaped
    Given the test plugin in mode "stderr"
    When the host undoes "abcdefgh" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" format 1 to 8 octets
    Then the request fails with "red \u{1b}[31malert"
    And the request's error is at most 64 KiB of standard error

  Scenario: A plugin starts with an empty environment
    Given the host's own environment is not empty
    And the sandbox is off
    And the test plugin in mode "env"
    Then the plugin's impl is "env "

  Scenario: A sandboxed plugin's environment holds only what its sandbox sets
    Given the host's own environment is not empty
    And the test plugin in mode "env"
    Then the plugin's environment holds only what its sandbox sets

  @linux
  Scenario: A plugin that allocates past its memory limit fails
    Given the plugin memory limit is 256 MiB
    And the test plugin in mode "good"
    When the host forwards "allocate" through "1.3.6.1.4.1.49974.1.0.1.2.99.1.1"
    Then the request fails with "exited"
