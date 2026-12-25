Feature: Writing with plugins
  As someone with files that are already compressed
  I want lysis to undo that compression with a plugin I name, and keep
  whichever is smaller
  So that a ZIP or a gzip file takes less room, and I can see which
  archives need a plugin to read

  Scenario: lysis config shows the plugins named for writing and the expansion caps
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "plugin: none (default)"
    And the output mentions "max-expansion: default 64 (default)"
    When I run lysis with "config --plugin lysis-preflate --max-expansion 1.3.6.1.4.1.49974.1.0.1.2.1.2.1=32"
    Then it succeeds
    And the output mentions "plugin: lysis-preflate (command line)"
    And the output mentions "max-expansion: default 64, 1.3.6.1.4.1.49974.1.0.1.2.1.2.1 32 (command line)"

  Scenario: Naming a plugin keeps plugins on without a config file
    When I run lysis with "config --no-config --plugin lysis-preflate"
    Then it succeeds
    And the output mentions "plugins: on (default)"

  Scenario: Naming a plugin with --no-plugins is refused
    When I run lysis with "config --no-plugins --plugin lysis-preflate"
    Then it fails with exit code 2
    And the error output mentions "--plugin names a plugin to write with, and --no-plugins turns plugins off"

  Scenario Outline: A bad expansion cap is refused
    When I run lysis with "config --max-expansion <cap>"
    Then it fails with exit code 2
    And the error output mentions "<why>"

    Examples:
      | cap         | why                                                 |
      | default=0   | an expansion cap is a whole number from 1 up         |
      | 1.2.3       | an expansion cap is written as a step id, =, and a number |
      | nonsense=4  | a step id or default                                |

  @unix
  Scenario: A config file that LYSIS_CONFIG names can't raise an expansion cap
    Given a config file holding "max-expansion: {default: 128}"
    When I run lysis with "config" and LYSIS_CONFIG naming the config file
    Then it fails with exit code 2
    And the error output mentions "max-expansion above its default"
    When I run lysis with "config --config home/.lysis/config.yml"
    Then it succeeds
    And the output mentions "max-expansion: default 128 (config file"

  @unix
  Scenario: The config file names the plugins to write with
    Given a config file holding "plugin: [lysis-preflate]\nmax-expansion: {1.3.6.1.4.1.49974.1.0.1.2.1.2.1: 16}"
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "plugin: lysis-preflate (config file"
    And the output mentions "max-expansion: default 64, 1.3.6.1.4.1.49974.1.0.1.2.1.2.1 16 (config file"

  @plugins
  Scenario: create preps a file with the plugin it names, and extract gives it back
    Given the test plugin is installed and its roots are in the config file
    And a folder "in" holding "a.pk" with 20000 octets the test plugin's prep step can shrink
    And a folder "in" holding "b.pk" with 30000 octets the test plugin's prep step can shrink
    When I run lysis with "create --plugin lysis-test-plugin -o p.lys in"
    Then it succeeds
    And the output mentions "2 prepped by a plugin"
    And the output mentions "reading this archive needs the plugin step 1.3.6.1.4.1.49974.1.0.1.2.99.2.1 format 1 (lysis-test-plugin "
    When I run lysis with "list p.lys"
    Then the output lists "in/a.pk" prepped by "1.3.6.1.4.1.49974.1.0.1.2.99.2.1 format 1 by lysis-test-plugin 1.0.0"
    And the error output mentions "note: reading this archive needs the plugin step 1.3.6.1.4.1.49974.1.0.1.2.99.2.1 format 1 (lysis-test-plugin "
    When I run lysis with "extract -C out p.lys"
    Then it succeeds
    And "out/in/a.pk" holds the same bytes as "in/a.pk"
    When I run lysis with "verify p.lys"
    Then it succeeds

  @plugins
  Scenario: The config file's plugin key names the plugin to write with
    Given the test plugin is installed and its roots are in the config file
    And the config file also holds "plugin: [lysis-test-plugin]"
    And a folder "in" holding "a.pk" with 20000 octets the test plugin's prep step can shrink
    When I run lysis with "create -o p.lys in"
    Then it succeeds
    And the output mentions "1 prepped by a plugin"

  @plugins
  Scenario: Without a plugin named, create preps nothing
    Given the test plugin is installed and its roots are in the config file
    And a folder "in" holding "a.pk" with 20000 octets the test plugin's prep step can shrink
    When I run lysis with "create -o p.lys in"
    Then it succeeds
    And the output doesn't mention "prepped by a plugin"
    When I run lysis with "list p.lys"
    Then the error output doesn't mention "needs the plugin step"

  @plugins
  Scenario Outline: A file the plugin <does> is written unprepped, with a note
    Given the test plugin is installed and its roots are in the config file
    And a folder "in" holding "a.pk" that starts with "<start>"
    When I run lysis with "create --plugin lysis-test-plugin -o p.lys in"
    Then it succeeds
    And the output mentions "0 prepped by a plugin"
    And the error output mentions "note: in/a.pk: not prepped: <why>"
    When I run lysis with "extract -C out p.lys"
    Then it succeeds
    And "out/in/a.pk" holds the same bytes as "in/a.pk"

    Examples:
      | does                       | start     | why                                                     |
      | fails on                   | PKfail    | the prep step failed: a plugin failed: lysis-test-plugin 1.0.0: |
      | declines                   | PKdecline | the prep step declined it                               |
      | grows past its own bound   | PKhuge    | the prep step failed: a plugin failed: lysis-test-plugin 1.0.0: |

  @plugins
  Scenario: An expansion cap below what a step gives leaves the file unprepped
    Given the test plugin is installed and its roots are in the config file
    And a folder "in" holding "a.pk" that starts with "PKgrow"
    When I run lysis with "create --plugin lysis-test-plugin -o p.lys in"
    Then it succeeds
    And the error output doesn't mention "not prepped"
    When I run lysis with "create --plugin lysis-test-plugin --max-expansion default=1 -o q.lys in"
    Then it succeeds
    And the error output mentions "note: in/a.pk: not prepped: the prep step failed: a plugin failed: lysis-test-plugin 1.0.0: the plugin failed: the transform's output is past the host's limit"
    When I run lysis with "create --plugin lysis-test-plugin --max-expansion default=1 --max-expansion 1.3.6.1.4.1.49974.1.0.1.2.99.2.1=2 -o r.lys in"
    Then it succeeds
    And the error output doesn't mention "not prepped"

  @plugins
  Scenario: A prepped stream the round trip can't undo leaves the file unprepped, with a note
    Given the test plugin is installed and its roots are in the config file
    And a folder "in" holding "a.pk" with 20000 octets the test plugin's prep step can shrink, but needs 2 GiB to undo
    When I run lysis with "create --plugin lysis-test-plugin --plugin-max-memory 4GiB -o p.lys in"
    Then it succeeds
    And the output mentions "0 prepped by a plugin"
    And the error output mentions "note: in/a.pk: not prepped: prepped: a plugin failed: undoing it: a plugin failed: lysis-test-plugin 1.0.0: it needs 2GiB of memory for this step, more than plugin-max-memory (1GiB)"

  Scenario: --plugin is refused on a command that only reads
    When I run lysis with "list --no-config --plugin lysis-preflate p.lys"
    Then it fails with exit code 2
    And the error output mentions "only create and config take it"

  @unix
  Scenario: A config file that LYSIS_CONFIG names can't name a plugin to write with
    Given a config file holding "plugin: [lysis-preflate]"
    When I run lysis with "config" and LYSIS_CONFIG naming the config file
    Then it fails with exit code 2
    And the error output mentions "plugin is read only from the default config file"

  @plugins
  Scenario: Naming a plugin that isn't installed stops create
    Given the test plugin is installed and its roots are in the config file
    And a folder "in" holding "a.txt" with 2000 bytes of text and "b.bin" with 300 random bytes
    When I run lysis with "create --plugin nope -o p.lys in"
    Then it fails with exit code 1
    And the error output mentions "no installed plugin named nope can write"
    And "p.lys" doesn't exist

  @plugins @preflate
  Scenario: A gzip file is prepped by the preflate plugin and read back byte for byte
    Given lysis-preflate is installed and its roots are in the config file
    And a folder "in" holding the gzip file "notes.txt.gz" of 200000 bytes of words
    When I run lysis with "create --plugin lysis-preflate -o p.lys in"
    Then it succeeds
    And the output mentions "1 prepped by a plugin"
    When I run lysis with "list p.lys"
    Then the output lists "in/notes.txt.gz" prepped by "1.3.6.1.4.1.49974.1.0.1.2.1.2.1 format 1 by lysis-preflate"
    When I run lysis with "extract -C out p.lys"
    Then it succeeds
    And "out/in/notes.txt.gz" holds the same bytes as "in/notes.txt.gz"

  @plugins @preflate
  Scenario: A PDF is prepped by the preflate plugin's PDF step and read back byte for byte
    Given lysis-preflate is installed and its roots are in the config file
    And a folder "in" holding the PDF file "report.pdf" of 200000 bytes of words
    And a folder "in" holding the gzip file "notes.txt.gz" of 100000 bytes of words
    When I run lysis with "create --plugin lysis-preflate -o p.lys in"
    Then it succeeds
    And the output mentions "2 prepped by a plugin"
    And the output mentions "reading this archive needs the plugin step 1.3.6.1.4.1.49974.1.0.1.2.1.2.2 format 1"
    When I run lysis with "list p.lys"
    Then the output lists "in/report.pdf" prepped by "1.3.6.1.4.1.49974.1.0.1.2.1.2.2 format 1 by lysis-preflate"
    And the output lists "in/notes.txt.gz" prepped by "1.3.6.1.4.1.49974.1.0.1.2.1.2.1 format 1 by lysis-preflate"
    When I run lysis with "verify p.lys"
    Then it succeeds
    When I run lysis with "extract -C out p.lys"
    Then it succeeds
    And "out/in/report.pdf" holds the same bytes as "in/report.pdf"
    And "out/in/notes.txt.gz" holds the same bytes as "in/notes.txt.gz"
