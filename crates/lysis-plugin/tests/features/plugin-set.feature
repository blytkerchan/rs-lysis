Feature: Choosing which installed plugin serves an id
  Each plugin has its own folder, named for it, with its program and its
  signed manifest, `<name>.lysplugin`. Scanning the plugin folder accepts
  each plugin by its manifest and checks its program's digest. For each id
  and format version, the accepted plugin with the highest versionNumber
  that reads it serves it. Only an accepted plugin runs, and its hello must
  match its signed manifest.

  Background:
    Given an empty plugin folder

  Scenario: An installed plugin is accepted and serves what its manifest offers
    Given the test plugin is installed as "lysis-test-plugin" version 1
    When the plugin folder is scanned
    Then "lysis-test-plugin" is accepted
    And format 2 of "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is read by "lysis-test-plugin"
    And "1.3.6.1.4.1.49974.1.0.1.2.99.2.1" is written by "lysis-test-plugin"
    And the installed "lysis-test-plugin" starts and speaks interface version 1

  Scenario: The newest build that reads a format serves it
    Given the test plugin is installed as "test-old" version 1 reading formats 1, 2
    And the test plugin is installed as "test-new" version 2 reading formats 2, 3
    When the plugin folder is scanned
    Then format 1 of "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is read by "test-old"
    And format 2 of "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is read by "test-new"
    And format 3 of "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is read by "test-new"
    And "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is written by "test-new"

  Scenario: A format no installed build reads is missing
    Given the test plugin is installed as "lysis-test-plugin" version 1
    When the plugin folder is scanned
    Then reading format 7 of "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is missing because "needs a plugin that reads format 7"
    And writing "1.3.6.1.4.1.49974.1.0.1.2.98.1.1" is missing because "needs a plugin that offers"

  Scenario: A program changed after it was signed is refused, and so is its plugin
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And the program of "lysis-test-plugin" is changed after it was signed
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "digest doesn't match its signed manifest"
    And writing "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is missing because "needs a plugin that offers"

  Scenario: A newest build that fails its check isn't replaced by an older one
    Given the test plugin is installed as "test-old" version 1 reading formats 1, 2
    And the test plugin is installed as "test-new" version 2 reading formats 1, 2
    And the manifest of "test-new" is changed after it was signed
    When the plugin folder is scanned
    Then the folder "test-new" is refused because "doesn't verify"
    And reading format 1 of "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is refused because "doesn't verify"

  Scenario: Two builds with one versionNumber are both refused
    Given the test plugin is installed as "test-a" version 1
    And the test plugin is installed as "test-b" version 1
    When the plugin folder is scanned
    Then writing "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is refused because "installed twice with versionNumber 1"

  Scenario: Two plugins whose ids nest are both refused, so no id has two owners or two roles
    Given a plugin "outer" with id "1.3.6.1.4.1.99999.1" offering "1.3.6.1.4.1.99999.1.1.1"
    And a plugin "inner" with id "1.3.6.1.4.1.99999.1.1" offering "1.3.6.1.4.1.99999.1.1.1.1"
    When the plugin folder is scanned
    Then writing "1.3.6.1.4.1.99999.1.1.1" is refused because "nests inside"
    And writing "1.3.6.1.4.1.99999.1.1.1.1" is refused because "nests inside"

  Scenario: An unsigned folder can't refuse plugins under the id it claims
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And an unsigned folder "junk" claiming the plugin id "1.3.6.1.4.1.49974"
    When the plugin folder is scanned
    Then "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is written by "lysis-test-plugin"
    And the folder "junk" is refused because "must carry 1 to 8 signatures"

  Scenario: An unsigned folder claiming an installed plugin's id refuses that plugin
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And an unsigned folder "junk" claiming the plugin id "1.3.6.1.4.1.49974.1.0.1.2.99"
    When the plugin folder is scanned
    Then writing "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is refused because "must carry 1 to 8 signatures"

  Scenario: A newest build whose manifest no longer parses lets the older one serve
    Given the test plugin is installed as "test-old" version 1 reading formats 1, 2
    And the test plugin is installed as "test-new" version 2 reading formats 1, 2
    And the manifest of "test-new" is cut short
    When the plugin folder is scanned
    Then format 1 of "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is read by "test-old"

  Scenario: The trust policy's minimum version keeps the older build out
    Given the test plugin is installed as "test-old" version 1 reading formats 1, 2
    And the test plugin is installed as "test-new" version 2 reading formats 1, 2
    And the manifest of "test-new" is cut short
    And the trust policy asks for version 2 of the test plugin
    When the plugin folder is scanned
    Then the folder "test-old" is refused because "older than the 2 the trust policy asks for"
    And reading format 1 of "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" is missing because "needs a plugin that reads format 1"

  @unix
  Scenario: A manifest that isn't a regular file is refused without blocking
    Given a folder "piped" whose manifest is a named pipe
    When the plugin folder is scanned
    Then the folder "piped" is refused because "isn't a regular file"

  @unix
  Scenario: A program that is a link is refused
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And the program of "lysis-test-plugin" is a link to its real file
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "isn't a regular file"

  Scenario: A program over the size limit is refused
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And the largest plugin program is 10 octets
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "max-plugin-program"

  Scenario: Only so many plugin folders are read
    Given the test plugin is installed as "test-a" version 1
    And the test plugin is installed as "test-b" version 2
    And at most 1 plugin folder is read
    When the plugin folder is scanned
    Then the folder "test-b" is refused because "max-plugins"
    And "test-a" is accepted

  Scenario: A manifest must name its folder
    Given the test plugin is installed as "lysis-test-plugin" named "something-else" in its manifest
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "names the plugin something-else"

  Scenario: A plugin with no binary for this platform is refused
    Given the test plugin is installed as "lysis-test-plugin" with no binary for this platform
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "has no binary for"

  Scenario: A folder without a manifest, a file and a badly named folder are refused
    Given a folder "empty" with no manifest
    And a file "notes.txt" in the plugin folder
    And a folder "Bad Name"
    When the plugin folder is scanned
    Then the folder "empty" is refused because "can't read empty.lysplugin"
    And the folder "notes.txt" is refused because "isn't a folder"
    And the folder "Bad Name" is refused because "isn't a plugin folder name"

  Scenario: A manifest over the size limit is refused before it is read
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And the largest plugin manifest is 100 octets
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "max-plugin-manifest"

  Scenario: A CRL beside a plugin counts for its signature
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And a CRL beside "lysis-test-plugin" revokes its signer before it was signed
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "revoked before the signature was made"

  Scenario: A CRL's extension may be in any case
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And a CRL named "REVOKED.CRL" beside "lysis-test-plugin" revokes its signer before it was signed
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "revoked before the signature was made"

  Scenario: A plugin whose name ends in .crl isn't read as its own CRL
    Given the test plugin is installed as "test.crl" version 1
    When the plugin folder is scanned
    Then "test.crl" is accepted

  Scenario: A CRL from the config counts for every plugin
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And the config gives a CRL that revokes the standard signer before it signed
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "revoked before the signature was made"

  Scenario: Only so many CRLs beside a plugin are read
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And 70 CRL files beside "lysis-test-plugin"
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "max-crls"

  @unix
  Scenario: A CRL beside a plugin that is a link is refused
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And a CRL beside "lysis-test-plugin" is a link
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "can't read linked.crl"

  Scenario: With no built-in root, nothing is accepted
    Given the test plugin is installed as "lysis-test-plugin" version 1
    And only the built-in roots are trusted
    When the plugin folder is scanned
    Then the folder "lysis-test-plugin" is refused because "accepts no plugin"

  Scenario: A plugin whose hello doesn't match its signed manifest is stopped
    Given the test plugin is installed as "lysis-test-plugin" version 1 reading formats 1, 3
    When the plugin folder is scanned
    Then the installed "lysis-test-plugin" fails to start because "doesn't match the signed manifest"
