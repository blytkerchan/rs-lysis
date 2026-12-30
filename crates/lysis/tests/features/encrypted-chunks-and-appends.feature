Feature: Keyed chunking and appends in encrypted archives
  An encrypted archive cuts its streams with FastCDC 2020 over a gear table
  of its own, derived with HKDF from the epoch's chunker key, so where its
  chunks end says nothing that a plain chunker would say about the same
  octets. An append given one of the archive's passwords goes on in the
  same epoch: its new blobs and its manifest are sealed under the same
  keys, it reuses the chunks already there, and its sealed manifest is
  bound to the one before it. These scenarios use small chunk sizes and the
  owasp-12mib Argon2id profile.

  Background:
    Given a new archive encrypted with the password "correct horse", chunking files of at least 65536 octets into chunks of 4096 to 32768 octets, 8192 on average

  Scenario: An encrypted archive's streams are cut with a keyed chunker
    When I add "big.bin" holding 262144 random bytes
    And I finish the new archive
    And the reader's password is "correct horse"
    Then the content of "big.bin" has more than 8 parts, none longer than 32768 octets
    And the parts of "big.bin" add up to 262144 octets
    And the manifest records keyed FastCDC 2020 by "fastcdc 5.0.0" with a threshold of 65536 and chunks of 4096, 8192 and 32768 octets
    And extracting "big.bin" gives back what was added
    And verifying the archive succeeds

  Scenario: The keyed chunker cuts elsewhere than the plain one
    When I add "big.bin" holding 262144 random bytes
    And I finish the new archive
    And the reader's password is "correct horse"
    Then the chunks of "big.bin" end elsewhere than a plain archive's chunks of the same octets

  Scenario: Shared runs are stored once inside an encrypted archive
    When I add "a.bin" holding 262144 random bytes
    And I add "b.bin" holding 40000 other random bytes, then the bytes of "a.bin"
    And I finish the new archive
    And the reader's password is "correct horse"
    Then the report says "b.bin" reused at least 12 chunks
    And extracting "b.bin" gives back what was added

  Scenario: An append with the password goes on in the same epoch
    When I add "a.bin" holding 524288 random bytes
    And I finish the new archive
    And the reader's password is "correct horse"
    And I append "b.bin" holding the first 16 chunks of "a.bin"
    Then the report says every chunk of "b.bin" was already in the archive
    And extracting "a.bin" gives back what was added
    And extracting "b.bin" gives back what was added
    And verifying the archive succeeds
    And checking the chain of manifests succeeds with 2 manifests
    And the archive's records hold 1 key epoch and 2 sealed manifests

  Scenario: An append with a wrong password is refused
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    And I try to append "b.txt" holding 100 bytes of repeated text with the password "wrong"
    Then it fails, saying "no password given opens"

  Scenario: An older sealed manifest that was changed is caught
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    And I try to append "b.txt" holding 100 bytes of repeated text with the password "correct horse"
    And one byte of the first sealed manifest's ciphertext is changed
    And the reader's password is "correct horse"
    Then checking the chain of manifests fails, saying "digest mismatch"

  Scenario: A plain append to an encrypted archive is refused
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    And I try to append "b.txt" holding 100 bytes of repeated text with no password
    Then it fails, saying "is encrypted"
