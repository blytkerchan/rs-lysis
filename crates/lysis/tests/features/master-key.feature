Feature: Archives encrypted with a master key
  A program that embeds Lysis, such as a backup tool, can hand the library
  a secret key it already holds, of 32 to 64 octets, in place of a
  password or beside one. A key slot wraps the epoch's random content key
  under a KEK derived from the key with HKDF and a random salt, so each
  epoch still has its own content key. A slot may carry a label in the
  clear, such as "backup-2027", so a tool can pick its slot when keys
  rotate. A key costs no Argon2id.

  Scenario: An archive made with a master key opens with it
    Given a new archive encrypted with the master key "k1"
    When I add "notes.txt" holding 5000 bytes of repeated text
    And I add "photo.bin" holding 20000 random bytes
    And I finish the new archive
    And the reader's master key is "k1"
    Then extracting "notes.txt" gives back what was added
    And extracting "photo.bin" gives back what was added
    And verifying the archive succeeds
    And the archive's records are "header, key epoch, blob, blob, sealed manifest, trailer"
    And the archive's octets don't hold the master key "k1"

  Scenario: Another key doesn't open it
    Given a new archive encrypted with the master key "k1"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    Then opening the archive with the master key "k2" fails, saying "no key or password given opens"
    And opening the archive fails, saying "is encrypted"

  Scenario: A key and a password both open an archive made with both
    Given a new archive encrypted with the master key "k1" and the password "correct horse"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    Then extracting "a.txt" with the master key "k1" gives back what was added
    And extracting "a.txt" with the password "correct horse" gives back what was added

  Scenario: A key opens its slot without paying for the password slots
    Given a new archive encrypted with the master key "k1" and the password "correct horse"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    Then the archive opens with the master key "k1" under an Argon2id budget of 1 KiB-iteration
    And opening the archive with the password "correct horse" under an Argon2id budget of 1 KiB-iteration fails, saying "argon2-budget"

  Scenario: A label picks the key's slot
    Given a new archive encrypted with the master keys "k1" labelled "backup-2026" and "k2" labelled "backup-2027"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    Then the archive's octets hold the text "backup-2027"
    And extracting "a.txt" with the master key "k2" labelled "backup-2027" gives back what was added
    And extracting "a.txt" with the master key "k2" gives back what was added
    And opening the archive with the master key "k2" labelled "backup-2026" fails, saying "no key or password given opens"

  Scenario: An append with the key goes on in the same epoch
    Given a new archive encrypted with the master key "k1"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    And I try to append "b.txt" holding 200 bytes of repeated text with the master key "k1"
    And the reader's master key is "k1"
    Then extracting "a.txt" gives back what was added
    And extracting "b.txt" gives back what was added
    And the archive's records hold 1 key epoch and 2 sealed manifests

  Scenario: A reader given a key doesn't read a plain archive in its place
    Given an archive written with "a.txt" holding 100 bytes of repeated text
    Then opening the archive with the master key "k1" fails, saying "a key was given"

  Scenario: A key of the wrong length, a label that is too long, or too many keys are refused
    Then a master key of 31 octets is refused, saying "32 to 64 octets"
    And a master key of 65 octets is refused, saying "32 to 64 octets"
    And a master key labelled with 65 octets is refused, saying "1 to 64 octets"
    And an archive encrypted with 17 master keys is refused, saying "at most 16"
