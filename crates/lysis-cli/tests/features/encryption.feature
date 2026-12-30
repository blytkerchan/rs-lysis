Feature: Password-encrypted archives on the command line
  As someone keeping private files in an archive
  I want to lock the archive with a password and open it with the same one
  So that whoever finds the archive can't read what is in it

  Passwords come from the terminal or from a file only the user can read,
  never from the command line. The tests use the 12 MiB Argon2id profile,
  so each try is quick.

  Background:
    Given a folder "in" holding "a.txt" with 20000 bytes of text and "sub/b.bin" with 3000 random bytes
    And a password file "pw.txt" holding "correct horse"

  Scenario: An archive made with a password file opens with it
    When I run lysis with "create --no-config --argon2-profile owasp-12mib --password-file pw.txt -o out.lys in"
    Then it succeeds
    And the output mentions "encrypted with 1 password"
    When I run lysis with "list --no-config --password-file pw.txt out.lys"
    Then it succeeds
    And the output lists "in/a.txt" and "in/sub/b.bin"
    And the error output mentions "the password slot needs 12 MiB of memory"
    When I run lysis with "extract --no-config --password-file pw.txt out.lys -C restored"
    Then it succeeds
    And "restored/in/a.txt" holds the same bytes as "in/a.txt"
    And "restored/in/sub/b.bin" holds the same bytes as "in/sub/b.bin"
    When I run lysis with "verify --no-config --password-file pw.txt out.lys"
    Then it succeeds

  Scenario: An encrypted archive with no password given is refused
    When I run lysis with "create --no-config --argon2-profile owasp-12mib --password-file pw.txt -o out.lys in"
    And I run lysis with "list --no-config out.lys"
    Then it fails with exit code 1
    And the error output mentions "this archive is encrypted: give its password"

  Scenario: A wrong password is refused
    Given a password file "wrong.txt" holding "battery staple"
    When I run lysis with "create --no-config --argon2-profile owasp-12mib --password-file pw.txt -o out.lys in"
    And I run lysis with "extract --no-config --password-file wrong.txt out.lys -C restored"
    Then it fails with exit code 1
    And the error output mentions "no password given opens this archive"
    And "restored/in/a.txt" doesn't exist

  Scenario: A password given for a plain archive is refused
    When I run lysis with "create --no-config -o out.lys in"
    And I run lysis with "list --no-config --password-file pw.txt out.lys"
    Then it fails with exit code 1
    And the error output mentions "isn't encrypted, but a password was given for it"

  Scenario: Each of two passwords opens the archive, and --slot tries only one slot
    Given a password file "second.txt" holding "battery staple"
    When I run lysis with "create --no-config --argon2-profile owasp-12mib --password-file pw.txt --password-file second.txt -o out.lys in"
    Then it succeeds
    And the output mentions "encrypted with 2 passwords"
    When I run lysis with "list --no-config --password-file second.txt out.lys"
    Then it succeeds
    And the error output mentions "the 2 password slots need up to 12 MiB of memory"
    When I run lysis with "list --no-config --password-file second.txt --slot 2 out.lys"
    Then it succeeds
    And the error output mentions "slot 2 needs 12 MiB of memory"
    When I run lysis with "list --no-config --password-file second.txt --slot 1 out.lys"
    Then it fails with exit code 1
    And the error output mentions "no password given opens this archive"
    When I run lysis with "list --no-config --password-file second.txt --slot 3 out.lys"
    Then it fails with exit code 2
    And the error output mentions "the archive has 2 slots"

  Scenario: --slot is refused without a password
    When I run lysis with "create --no-config --argon2-profile owasp-12mib --password-file pw.txt -o out.lys in"
    And I run lysis with "list --no-config --slot 1 out.lys"
    Then it fails with exit code 2
    And the error output mentions "--slot picks the slot a password is tried on"

  Scenario: --password needs a terminal
    When I run lysis with "create --no-config --password -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "--password reads the password from a terminal"
    And "out.lys" doesn't exist

  Scenario: An empty password file is refused
    Given a password file "empty.txt" holding ""
    When I run lysis with "create --no-config --password-file empty.txt -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "empty.txt: it holds no password"

  @unix
  Scenario: A password file others can read is refused
    Given a password file "open.txt" holding "correct horse" that others can read
    When I run lysis with "create --no-config --password-file open.txt -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "others can read it"
    And "out.lys" doesn't exist

  Scenario: Argon2id costs over the reader's limits are refused before any work
    When I run lysis with "create --no-config --argon2-memory 8GiB --password-file pw.txt -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "argon2-max-memory"
    And "out.lys" doesn't exist

  Scenario: The Argon2id parameters override the profile
    When I run lysis with "create --no-config --argon2-profile owasp-12mib --argon2-iterations 2 --argon2-memory 8MiB --password-file pw.txt -o out.lys in"
    Then it succeeds
    When I run lysis with "list --no-config --password-file pw.txt out.lys"
    Then it succeeds
    And the error output mentions "the password slot needs 8 MiB of memory"

  Scenario: Only one AEAD is supported for now
    When I run lysis with "create --no-config --aead chacha20-poly1305 --password-file pw.txt -o out.lys in"
    Then it fails with exit code 2
    And the error output mentions "aes-256-gcm-siv"

  Scenario: The encryption settings show where they came from
    When I run lysis with "config --no-config --argon2-profile owasp-46mib --segment-size 64KiB"
    Then it succeeds
    And the output mentions "argon2-profile: owasp-46mib (command line)"
    And the output mentions "segment-size: 64 KiB (command line)"
    And the output mentions "aead: aes-256-gcm-siv (default)"
    And the output mentions "argon2-max-memory: 4 GiB (default)"
    And the output mentions "argon2-budget: 64 GiB (default)"

  Scenario: A password flag is refused where nothing is encrypted or read
    When I run lysis with "config --no-config --password-file pw.txt"
    Then it fails with exit code 2

  @linux
  Scenario: The default Argon2id profile makes an archive that opens
    When I run lysis with "create --no-config --password-file pw.txt -o out.lys in"
    Then it succeeds
    When I run lysis with "extract --no-config --password-file pw.txt out.lys -C restored"
    Then it succeeds
    And the error output mentions "the password slot needs 2 GiB of memory"
    And "restored/in/a.txt" holds the same bytes as "in/a.txt"
