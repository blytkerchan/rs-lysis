@unix
Feature: The configuration file
  As someone who runs lysis often
  I want my usual settings in a file, with the command line on top
  So that I type less, and a script can still say exactly what it wants

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes

  Scenario: Settings come from the config file
    Given a config file holding "exclude-codec: [zstd, xz]"
    When I run lysis with "create -o out.lys in"
    And I run lysis with "list out.lys"
    Then the output lists "in/a.txt" with the codec "stored"

  Scenario: The command line replaces a list from the config file
    Given a config file holding "exclude-codec: [zstd, xz]"
    When I run lysis with "create --exclude-codec xz -o out.lys in"
    And I run lysis with "list out.lys"
    Then the output lists "in/a.txt" with the codec "zstd"

  Scenario: An unknown key is refused, with the file and the line
    Given a config file holding "hash: sha2-256\nexclude-codecs: [zstd]"
    When I run lysis with "create -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "config.yml"
    And the error output mentions "line 2"

  Scenario: A config file named on the command line must exist
    When I run lysis with "create --config missing.yml -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "missing.yml"

  Scenario: The default config file may be missing
    Given no config file
    When I run lysis with "create -o out.lys in"
    Then it succeeds

  Scenario: A config file other users can change is refused
    Given a config file holding "jobs: 1"
    And other users can write to the config file
    When I run lysis with "create -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "others can write"

  Scenario: The config file can lower a reader limit but not raise it
    Given a config file holding "max-manifest: 2GiB"
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "list out.lys"
    Then it fails with exit code 2
    And the error output mentions "only lower"
    When I run lysis with "list --no-config --max-manifest 2GiB out.lys"
    Then it succeeds

  Scenario: The config file can lower a reader limit
    Given a config file holding "max-zstd-window-log: 10"
    When I run lysis with "create --no-config --exclude-codec xz -o out.lys in"
    And I run lysis with "verify out.lys"
    Then it fails with exit code 1
    And the error output mentions "window"

  Scenario: lysis config shows where each setting came from
    Given a config file holding "jobs: 3"
    When I run lysis with "config --zstd-level 12"
    Then it succeeds
    And the output mentions "jobs: 3 (config file"
    And the output mentions "zstd-level: 12 (command line)"
    And the output mentions "xz-preset: 9e (default)"

  Scenario: The config file can lower an Argon2id limit but not raise it
    Given a config file holding "argon2-max-memory: 8GiB"
    When I run lysis with "config"
    Then it fails with exit code 2
    And the error output mentions "argon2-max-memory"

  Scenario: The config file sets the Argon2id profile
    Given a config file holding "argon2-profile: owasp-12mib\nargon2-max-iterations: 8"
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "argon2-profile: owasp-12mib (config file"
    And the output mentions "argon2-max-iterations: 8 (config file"

  Scenario: The manifest's zstd level shows in config
    Given a config file holding "manifest-zstd-level: 7"
    When I run lysis with "config"
    Then it succeeds
    And the output mentions "manifest-zstd-level: 7"

  Scenario: The manifest's zstd level can be set for one run
    When I run lysis with "create --no-config --manifest-zstd-level 3 -o out.lys in"
    Then it succeeds

  Scenario: A manifest zstd level out of range is refused
    When I run lysis with "create --no-config --manifest-zstd-level 23 -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "manifest-zstd-level"
