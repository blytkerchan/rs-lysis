Feature: Password-encrypted archives
  A writer given passwords makes one random content key, wraps it in a
  password slot for each password, and seals every blob and the manifest
  with AES-256-GCM-SIV under keys derived from it. Blob keys and content
  digests are HMACs under a key from the content key, so the archive
  doesn't show which files it holds. In the clear are the header, the key
  epoch, the trailer, and each blob's fields before its sealed payload: its
  keyed key, its codec and its size. These scenarios use the owasp-12mib
  Argon2id profile, so they run quickly.

  Scenario: An encrypted archive round-trips with its password
    Given a new archive encrypted with the password "correct horse"
    When I add "notes.txt" holding 5000 bytes of repeated text
    And I add "photo.bin" holding 20000 random bytes
    And I finish the new archive
    And the reader's password is "correct horse"
    Then extracting "notes.txt" gives back what was added
    And extracting "photo.bin" gives back what was added
    And verifying the archive succeeds
    And the archive's records are "header, key epoch, blob, blob, sealed manifest, trailer"
    And checking the chain of manifests succeeds with 1 manifest

  Scenario: Nothing of the files is in the clear
    Given a new archive encrypted with the password "correct horse"
    When I add "secret-plans.txt" holding 5000 bytes of repeated text
    And I add "photo.bin" holding 20000 random bytes
    And I finish the new archive
    Then the archive's octets don't hold the text "secret-plans"
    And the archive's octets don't hold the first 64 bytes of "photo.bin"
    And no plain digest of "photo.bin" or "secret-plans.txt" is in the archive
    And the reader's password is "correct horse"
    And every blob key and content digest in the manifest is an HMAC with "SHA-2-256"

  Scenario: Either of two passwords opens the archive
    Given a new archive encrypted with the passwords "alpha" and "beta"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    Then extracting "a.txt" with the password "alpha" gives back what was added
    And extracting "a.txt" with the password "beta" gives back what was added

  Scenario: Without its password, an encrypted archive doesn't open
    Given a new archive encrypted with the password "correct horse"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    Then opening the archive fails, saying "is encrypted"
    And opening the archive with the password "wrong" fails, saying "no password given opens"

  Scenario: A plain archive is refused when encryption is required
    Given an archive written with "a.txt" holding 100 bytes of repeated text
    Then opening the archive with the password "x", requiring encryption, fails, saying "isn't encrypted"

  Scenario: A reader given a password doesn't read a plain archive in its place
    Given an archive written with "a.txt" holding 100 bytes of repeated text
    Then opening the archive with the password "x" fails, saying "a password was given"

  Scenario: A changed header stops every password
    Given a new archive encrypted with the password "correct horse"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    And the header's tool string is changed to one of the same length
    Then opening the archive with the password "correct horse" fails, saying "no password given opens"

  Scenario: A changed sealed blob doesn't extract
    Given a new archive encrypted with the password "correct horse"
    When I add "photo.bin" holding 20000 random bytes
    And I finish the new archive
    And the reader's password is "correct horse"
    And one byte in the middle of the payload for "photo.bin" is changed
    Then extracting "photo.bin" fails, saying "failed its check"
    And verifying the archive fails, saying "digest mismatch"

  Scenario: A changed sealed manifest is refused
    Given a new archive encrypted with the password "correct horse"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    And one byte of the sealed manifest's ciphertext is changed
    Then opening the archive with the password "correct horse" fails, saying "digest mismatch: manifest"
    When the trailer's manifest digest is rewritten to match
    Then opening the archive with the password "correct horse" fails, saying "failed its check"

  Scenario: A sealed blob relabelled with another codec doesn't open
    Given a new archive encrypted with the password "correct horse"
    When I add "photo.bin" holding 20000 random bytes
    And I finish the new archive
    And the reader's password is "correct horse"
    And the codec implementation named in the blob for "photo.bin" is changed to one of the same length
    Then extracting "photo.bin" fails, saying "failed its check"

  Scenario: An encrypted append to a plain archive is refused
    Given an archive written with "a.txt" holding 100 bytes of repeated text
    When I try to append "b.txt" holding 100 bytes of repeated text with the password "x"
    Then it fails, saying "plain archive"

  Scenario: An encrypted archive can't be appended to yet
    Given a new archive encrypted with the password "correct horse"
    When I add "a.txt" holding 100 bytes of repeated text
    And I finish the new archive
    When I try to append "b.txt" holding 100 bytes of repeated text with no password
    Then it fails, saying "appending to an encrypted archive"
    When I try to append "b.txt" holding 100 bytes of repeated text with the password "correct horse"
    Then it fails, saying "appending to an encrypted archive"

  Scenario: An empty encrypted archive round-trips
    Given a new archive encrypted with the password "correct horse"
    When I finish the new archive
    And the reader's password is "correct horse"
    Then the archive lists 0 files
    And verifying the archive succeeds

  Scenario: An encryption with no password is refused
    When I try to start an archive encrypted with no password
    Then starting the archive fails, saying "1 to 16 passwords"
