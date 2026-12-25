Feature: The plugin sandbox
  Every plugin runs in a sandbox by default, signed or not: it can't open
  the user's files, reach the network or start processes, and it gets no
  descriptor or handle but its three pipes. It runs the copy of its program
  whose digest was checked when it started, never the file in its folder.
  The config file can turn the sandbox off for a plugin it trusts; the
  memory, time and output limits apply either way. Lysis has a sandbox on
  Linux (seccomp and Landlock) and on Windows (an AppContainer of its own
  for each start, and a job object).

  @sandbox
  Scenario Outline: A sandboxed plugin can't reach outside its pipes
    Given the test plugin in mode "<probe>"
    Then the plugin's impl is "<probe> denied"

    Examples:
      | probe         |
      | probe-read    |
      | probe-list    |
      | probe-write   |
      | probe-spawn   |

  # On Windows, Winsock doesn't start in an empty environment (it needs
  # SystemRoot), so a connection fails there whatever the sandbox allows;
  # the network is closed by the AppContainer having no capabilities.
  @linux
  Scenario: A sandboxed plugin can't connect over loopback
    Given the test plugin in mode "probe-connect"
    Then the plugin's impl is "probe-connect denied"

  # On Windows a sandboxed plugin's temporary folder is its AppContainer's
  # own, made for that start and removed with its profile afterwards.
  @linux
  Scenario: A sandboxed plugin has no temporary folder it can write
    Given the test plugin in mode "probe-temp"
    Then the plugin's impl is "probe-temp denied"

  @linux
  Scenario: A sandboxed plugin can't open a socket
    Given the test plugin in mode "probe-socket"
    Then the plugin's impl is "probe-socket denied"

  @sandbox
  Scenario: A sandboxed plugin leaves nothing in the user's folders
    Given the test plugin in mode "probe-write"
    Then the probe folder holds no file "probe.txt"

  @sandbox
  Scenario Outline: With the sandbox off, a plugin runs with its owner's rights
    Given the sandbox is off
    And the test plugin in mode "<probe>"
    Then the plugin's impl is "<probe> allowed"

    Examples:
      | probe         |
      | probe-read    |
      | probe-list    |
      | probe-spawn   |

  @linux
  Scenario: With the sandbox off, a plugin can connect over loopback
    Given the sandbox is off
    And the test plugin in mode "probe-connect"
    Then the plugin's impl is "probe-connect allowed"

  @linux
  Scenario: With the sandbox off, a plugin can open a socket
    Given the sandbox is off
    And the test plugin in mode "probe-socket"
    Then the plugin's impl is "probe-socket allowed"

  @unix
  Scenario: A plugin gets no descriptor the host was started with
    Given the host holds a descriptor that stays open across exec
    And the sandbox is off
    And the test plugin in mode "probe-fds"
    Then the plugin's impl is "probe-fds none"

  @sandbox
  Scenario: The memory limit holds from the plugin's first instruction
    Given the plugin memory limit is 64 MiB
    And the test plugin in mode "probe-alloc"
    Then the plugin's impl is "probe-alloc refused"

  @sandbox
  Scenario: The memory limit holds with the sandbox off too
    Given the sandbox is off
    And the plugin memory limit is 64 MiB
    And the test plugin in mode "probe-alloc"
    Then the plugin's impl is "probe-alloc refused"

  Scenario: A program changed after its folder was scanned doesn't run
    Given an empty plugin folder
    And the test plugin is installed as "lysis-test-plugin" version 1
    When the plugin folder is scanned
    And the program of "lysis-test-plugin" is changed after it was signed
    Then the installed "lysis-test-plugin" fails to start because "its program's digest doesn't match its signed manifest"

  Scenario: A program removed after its folder was scanned doesn't run
    Given an empty plugin folder
    And the test plugin is installed as "lysis-test-plugin" version 1
    When the plugin folder is scanned
    And the program of "lysis-test-plugin" is removed
    Then the installed "lysis-test-plugin" fails to start because "can't read its program"

  @no-sandbox
  Scenario: Where Lysis has no sandbox, a plugin runs only with the sandbox off
    Given an empty plugin folder
    And the test plugin is installed as "lysis-test-plugin" version 1
    And the sandbox is on
    When the plugin folder is scanned
    Then the installed "lysis-test-plugin" fails to start because "Lysis has no sandbox for plugins on this system"
