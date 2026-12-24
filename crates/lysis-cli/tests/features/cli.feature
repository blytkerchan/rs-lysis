Feature: Command line basics
  As someone restoring an archive years from now
  I want lysis to tell me exactly which version it is
  So that I can match it to the files it wrote

  Scenario: Printing the version
    When I run lysis with "--version"
    Then it succeeds
    And the output starts with "lysis "

  Scenario: Running without a command
    When I run lysis with no arguments
    Then it fails with exit code 2
    And the error output mentions "Usage"
