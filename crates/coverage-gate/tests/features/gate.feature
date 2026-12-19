Feature: Branch coverage per generic instantiation
  As the maintainer of a Rust workspace
  I want every instantiation of a generic function held to the branch threshold
  So that code that behaves differently per type is tested for each type

  Scenario: An instantiation below the threshold fails the gate
    Given a generic function with two instantiations
    And the first instantiation takes every branch outcome
    And the second instantiation takes half of its branch outcomes
    When the gate checks the export at 95 percent
    Then the gate fails
    And the report names the second instantiation

  Scenario: Copies from separate test binaries are merged
    Given a non-generic function compiled into two test binaries
    And each copy takes a different half of the branch outcomes
    When the gate checks the export at 95 percent
    Then the gate passes
    And the function counts once, with every outcome covered

  Scenario: Test code is left out
    Given a function in a test file that takes none of its branch outcomes
    When the gate checks the export at 95 percent
    Then the gate passes

  Scenario Outline: The exit code says what happened
    Given an export file where every branch outcome is <state>
    When the gate runs as a command with <args>
    Then it exits with code <code>

    Examples:
      | state     | args          | code |
      | covered   | the export    | 0    |
      | untaken   | the export    | 1    |
      | covered   | no arguments  | 2    |
