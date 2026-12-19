Feature: Library version
  As software that embeds Lysis
  I want to read the library's version
  So that I can record which Lysis wrote an archive

  Scenario: Reading the version line
    When an application asks the library for its version line
    Then the version line starts with "lysis "
    And the version line ends with the library version
