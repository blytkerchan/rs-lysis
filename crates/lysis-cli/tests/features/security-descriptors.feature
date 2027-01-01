@windows
Feature: Windows security descriptors on the command line
  As someone backing up a folder tree on Windows
  I want to choose whether each file's security descriptor goes in the archive
  So that an archive I share doesn't carry the access lists of my machine

  create records each file's and folder's security descriptor unless
  record-metadata, on the command line or in the configuration file,
  leaves out win-security.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: Security descriptors are recorded by default
    When I run lysis with "create --no-config -o out.lys in"
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" with a security descriptor
    And the archive "out.lys" lists "in/sub" with a security descriptor

  Scenario: record-metadata in the config file leaves them out of the archive
    Given a config file holding "record-metadata: [times, mode]"
    When I run lysis with "create -o out.lys in"
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" with no security descriptor
    And the archive "out.lys" lists "in/sub" with no security descriptor

  Scenario: record-metadata on the command line leaves them out of the archive
    When I run lysis with "create --no-config --record-metadata times -o out.lys in"
    Then it succeeds
    And the archive "out.lys" lists "in/a.txt" with no security descriptor
