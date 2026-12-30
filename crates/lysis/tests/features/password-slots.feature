Feature: Password slots and sealed records
  As someone who encrypts an archive with a password
  I want the content key wrapped so that only my password opens it, and every
  sealed record checked before a byte of it is released
  So that a wrong password, a moved slot or a changed record never decrypts to
  something else

  Background:
    Given an encryption epoch 0 for a SHA-2-256 archive header, with AES-256-GCM-SIV and AES-256 Key Wrap

  Scenario: A password slot opens with its password
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    And I open the slot with "correct horse"
    Then the slot gives back the content key
    And the content key matches the epoch's commitment

  Scenario: A wrong password doesn't open the slot
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    And I open the slot with "battery staple"
    Then the slot doesn't open

  Scenario Outline: A slot that was moved or changed doesn't open
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    And <change>
    And I open the slot with "correct horse"
    Then the slot doesn't open

    Examples:
      | change                                          |
      | the slot is moved to an archive with another header |
      | the slot is moved to epoch 1                    |
      | the slot's Argon2id memory is changed to 16384 KiB |
      | the slot's KEK salt is changed                  |
      | the slot's Argon2id salt is changed             |

  Scenario: A content key that doesn't match the commitment is refused
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    And the epoch's commitment is changed
    And I open the slot with "correct horse"
    Then opening the slot fails, saying "commitment"

  Scenario: A slot made with the default profile stores only its salt
    When I make a password slot for "correct horse" with the "rfc9106-high-memory" profile, without deriving
    Then the slot's Argon2id parameters hold only the salt

  Scenario Outline: Argon2id settings past a limit are refused before any work
    When I make a password slot for "correct horse" with memory <memory> KiB, <iterations> iterations and <lanes> lanes, without deriving
    And I open the slot with "correct horse" within a budget of <budget> KiB-iterations
    Then opening the slot fails, saying "<message>"
    And no key was derived

    Examples:
      | memory  | iterations | lanes | budget      | message           |
      | 4194305 | 1          | 4     | 68719476736 | argon2-max-memory |
      | 12288   | 17         | 1     | 68719476736 | iterations        |
      | 12288   | 1          | 65    | 68719476736 | parallelism       |
      | 12288   | 3          | 1     | 24576       | argon2-budget     |

  Scenario: A PBKDF2 slot is not supported yet
    When I make a password slot whose KDF is PBKDF2
    And I open the slot with "correct horse"
    Then opening the slot fails, saying "PBKDF2"

  Scenario Outline: An epoch with another AEAD is not supported yet
    When the epoch names the AEAD "<oid>"
    Then checking the epoch fails, saying "<message>"

    Examples:
      | oid                     | message           |
      | 2.16.840.1.101.3.4.1.46 | AES-256-GCM       |
      | 1.2.840.113549.1.9.16.3.18 | ChaCha20-Poly1305 |
      | 1.2.3.4                 | AEAD              |

  Scenario Outline: A sealed record round-trips at every length
    When I seal <length> octets in segments of 4096 octets
    Then the sealed record is <sealed> octets
    And opening it gives back the same octets

    Examples:
      | length | sealed |
      | 0      | 16     |
      | 1      | 17     |
      | 4095   | 4111   |
      | 4096   | 4112   |
      | 4097   | 4129   |
      | 20000  | 20080  |

  Scenario Outline: A changed sealed record is refused before any of the changed part is released
    When I seal 12000 octets in segments of 4096 octets
    And <change>
    Then opening it fails, saying "<message>"
    And at most <released> octets were released

    Examples:
      | change                                        | message          | released |
      | one bit of the third segment is flipped       | failed its check | 8192     |
      | the last segment is cut off                   | failed its check | 4096     |
      | the second and third segments are swapped     | failed its check | 4096     |
      | 5 stray octets are added at the end           | failed its check | 8192     |
      | it is cut to 5 octets past the second segment | segments         | 0        |
      | it is opened with other associated data       | failed its check | 0        |
      | it is opened as a manifest, not a blob        | failed its check | 0        |

  Scenario: A slot whose KDF isn't supported is passed over for one that is
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    And a PBKDF2 slot is put before it
    And I open the slot with "correct horse"
    Then the slot gives back the content key

  Scenario: A slot passed over is still held to the format's lengths
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    And a PBKDF2 slot with a 7-octet wrapped key is put after it
    And I open the slot with "correct horse"
    Then opening the slot fails, saying "wrapped key"

  Scenario: Every slot's cost is checked before any slot is tried
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    And a slot with 17 Argon2id iterations is put after it
    And I open the slot with "correct horse"
    Then opening the slot fails, saying "iterations"

  Scenario: The epoch's hash is bound to the slot
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    And the epoch is said to use SHA-3-256
    And I open the slot with "correct horse"
    Then the slot doesn't open

  Scenario Outline: Segment sizes outside the format's range are refused
    When I try to seal 10 octets in segments of <size> octets
    Then sealing fails, saying "segment size"

    Examples:
      | size     |
      | 4095     |
      | 16777217 |

  Scenario: The epoch record holds its salts and checks them
    When I make a password slot for "correct horse" with the "owasp-12mib" profile
    Then the epoch record round-trips through DER
    And the epoch's CK salt is 32 random octets
    And checking an epoch with no slots fails, saying "1 to 256"
