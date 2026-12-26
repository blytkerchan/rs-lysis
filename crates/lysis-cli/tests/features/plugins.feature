Feature: Plugins
  As someone with archives that need a plugin to read
  I want lysis to use the plugins I installed, and to say which it uses
  So that I can read those archives, and a service that opens untrusted
  archives runs none by accident

  Scenario: lysis config shows the plugin settings and where each came from
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "plugins: on (default)"
    And the output mentions "plugin-max-memory: 1GiB (default)"
    And the output mentions "plugin-time-per-mib: 60s (default)"
    And the output mentions "plugin-sandbox-off: none (default)"
    And the output mentions "plugin-timestamp-required: true (default)"

  Scenario: --no-plugins turns plugins off, and so does --no-config
    When I run lysis with "config --no-plugins"
    Then the output mentions "plugins: off (command line)"
    When I run lysis with "config --no-config"
    Then the output mentions "plugins: off (command line)"

  @unix
  Scenario: The config file can raise a plugin limit, and set a ceiling no flag passes
    Given a config file holding "plugin-max-memory: 2GiB\nplugin-max-memory-ceiling: 3GiB"
    When I run lysis with "config"
    Then the output mentions "plugin-max-memory: 2GiB (config file"
    When I run lysis with "config --plugin-max-memory 4GiB"
    Then it fails with exit code 2
    And the error output mentions "plugin-max-memory-ceiling"

  @unix
  Scenario: A config file that LYSIS_CONFIG names can't loosen the plugins' trust
    Given a config file holding "plugin-sandbox-off: [1.3.6.1.4.1.49974]"
    When I run lysis with "config" and LYSIS_CONFIG naming the config file
    Then it fails with exit code 2
    And the error output mentions "plugin-sandbox-off"
    And the error output mentions "--config"
    When I run lysis with "config --config home/.lysis/config.yml"
    Then it succeeds
    And the output mentions "plugin-sandbox-off: 1.3.6.1.4.1.49974 (config file"

  @unix
  Scenario: A config file that LYSIS_CONFIG names can tighten them
    Given a config file holding "plugin-max-memory: 512MiB\nplugin-timestamp-required: true"
    When I run lysis with "config" and LYSIS_CONFIG naming the config file
    Then it succeeds
    And the output mentions "plugin-max-memory: 512MiB (config file"

  @unix @release-build
  Scenario: Only a developer build reads developer roots
    Given a config file holding "dev-plugin-roots: [root.der]"
    When I run lysis with "config"
    Then it fails with exit code 2
    And the error output mentions "developer build"

  @dev-build
  Scenario: A developer build says so
    When I run lysis with "--version"
    Then it succeeds
    And the output mentions "developer build"

  @plugins
  Scenario: A file made by a plugin codec is read with the installed plugin
    Given the test plugin is installed and its roots are in the config file
    And an archive "p.lys" holding "a.txt" made by the test plugin's codec
    When I run lysis with "extract -C out p.lys"
    Then it succeeds
    And "out/a.txt" holds what was crafted
    And the error output mentions "developer roots"
    When I run lysis with "verify p.lys"
    Then it succeeds
    When I run lysis with "list p.lys"
    Then the output lists "a.txt" with the codec "1.3.6.1.4.1.49974.1.0.1.2.99.1.1 format 1 by lysis-test-plugin 1.0.0"

  @plugins
  Scenario: A file prepped by a plugin is read with the installed plugin
    Given the test plugin is installed and its roots are in the config file
    And an archive "p.lys" holding "b.txt" prepped by the test plugin
    When I run lysis with "extract -C out p.lys"
    Then it succeeds
    And "out/b.txt" holds what was crafted
    When I run lysis with "list p.lys"
    Then the output lists "b.txt" with the codec "1.3.6.1.4.1.49974.1.0.1.2.99.2.1 format 1 by lysis-test-plugin 1.0.0, then stored"

  @plugins
  Scenario: With plugins off, a file that needs one names it
    Given the test plugin is installed and its roots are in the config file
    And an archive "p.lys" holding "a.txt" made by the test plugin's codec
    When I run lysis with "extract --no-plugins -C out p.lys"
    Then it fails with exit code 1
    And the error output mentions "needs a plugin"
    When I run lysis with "list --config home/.lysis/config.yml --plugin-dir elsewhere p.lys"
    Then the output lists "a.txt" with the codec "1.3.6.1.4.1.49974.1.0.1.2.99.1.1 format 1 (no plugin)"

  @plugins
  Scenario: A timestamp authority's CRL past its next update still counts, with a warning
    Given the test plugin is installed and its roots are in the config file
    And a CRL past its next update from the test timestamp authority's CA is beside the plugin
    And an archive "p.lys" holding "a.txt" made by the test plugin's codec
    When I run lysis with "extract -C out p.lys"
    Then it succeeds
    And "out/a.txt" holds what was crafted
    And the error output mentions "warning: the plugin lysis-test-plugin: a CRL for the timestamp authority's path is past its next update"

  @plugins
  Scenario: A plugin the config doesn't trust is ignored, saying why
    Given the test plugin is installed and its roots are in the config file
    And the config file trusts no developer roots
    And an archive "p.lys" holding "a.txt" made by the test plugin's codec
    When I run lysis with "extract -C out p.lys"
    Then it fails with exit code 1
    And the error output mentions "warning: ignored the plugin in"
    And the error output mentions "accepts no plugin"
    And the error output mentions "needs a plugin"

  @plugins @unix
  Scenario: A plugin folder others can write to stops only what needs a plugin
    Given the test plugin is installed and its roots are in the config file
    And other users can write to the plugin folder
    And a folder "in" holding "a.txt" with 2000 bytes of text and "b.bin" with 300 random bytes
    When I run lysis with "create -o plain.lys in"
    And I run lysis with "extract -C plain plain.lys"
    Then it succeeds
    Given an archive "p.lys" holding "a.txt" made by the test plugin's codec
    When I run lysis with "extract -C out p.lys"
    Then it fails with exit code 1
    And the error output mentions "others can write"
    And the error output mentions "no plugins can be used"

  @plugins
  Scenario: list says when plugins are off
    Given the test plugin is installed and its roots are in the config file
    And an archive "p.lys" holding "a.txt" made by the test plugin's codec
    When I run lysis with "list --no-plugins p.lys"
    Then the output lists "a.txt" with the codec "1.3.6.1.4.1.49974.1.0.1.2.99.1.1 format 1 (plugins off)"
