Feature: Timestamps on plugin signatures
  Each plugin signature carries an RFC 3161 timestamp from a timestamp
  authority Lysis trusts. The signer's path is checked at the time the
  timestamp gives, so a plugin stays accepted after its signer's
  certificate expires. The authority's own path must hold now. The
  authority's key is ML-DSA-87, and its digests are 384 bits or more.

  Background:
    Given the test roots, a main one and a spare
    And a manifest for the test plugin

  # What is accepted

  Scenario: A timestamp that names its authority by key identifier is accepted
    Given the timestamp names its authority by key identifier
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A timestamp with every optional field, CRLs and unsigned attributes inside is accepted
    Given the timestamp has every optional field
    And the timestamp names its authority's certificate with SHA-512
    And the timestamp has a non-critical extension
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  # RFC 5754: a verifier accepts a SHA-2 AlgorithmIdentifier with its
  # parameters absent or NULL. `openssl ts -query` writes NULL.

  Scenario: A message imprint whose SHA-2 identifier has NULL parameters is accepted
    Given the timestamp's message imprint identifier has NULL parameters
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: An attribute digest whose SHA-2 identifier has NULL parameters is accepted
    Given the timestamp's attribute digest identifier has NULL parameters
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: The SignedData may list with NULL parameters the digest its SignerInfo leaves them out of
    Given the timestamp's SignedData lists its digest with NULL parameters
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: The SignerInfo may name with NULL parameters the digest its SignedData lists without
    Given the timestamp's SignerInfo names its digest with NULL parameters
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: signing-certificate-v2 may name its SHA-2 digest with NULL parameters
    Given the timestamp names its authority's certificate with SHA-512 and NULL parameters
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: SHA-256 with NULL parameters isn't signing-certificate-v2's DEFAULT, so it may be written out
    Given the timestamp names its authority's certificate with SHA-256 and NULL parameters
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A time with a fraction of a second is accepted
    Given the timestamp's time has a fraction of a second
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A time a little ahead of the local clock is accepted
    Given the timestamp is 200 seconds after now
    And the trust policy doesn't require CRLs
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: Without a required timestamp, a signature counts while its path is valid now
    Given the trust policy doesn't require timestamps
    And the signature has no timestamp
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: Without a timestamp, an expired signer certificate is refused
    Given the trust policy doesn't require timestamps
    And the signature has no timestamp
    And the signer's certificate expired before now
    When the plugin is checked
    Then it is refused because "isn't valid now"

  Scenario: The trust policy can name the TSA policies it accepts
    Given the trust policy accepts only the test TSA policy
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  # The timestamp itself

  Scenario: A signature without a timestamp is refused
    Given the signature has no timestamp
    When the plugin is checked
    Then it is refused because "has no timestamp, and the trust policy requires one"

  Scenario: A timestamp over another signature is refused
    Given the timestamp is over another signature
    When the plugin is checked
    Then it is refused because "isn't over this signature"

  Scenario: A timestamp whose own signature fails is refused
    Given the timestamp's signature is damaged
    When the plugin is checked
    Then it is refused because "timestamp's signature doesn't verify"

  Scenario: A timestamp from too far in the future is refused
    Given the timestamp is 301 seconds after now
    When the plugin is checked
    Then it is refused because "later than now"

  Scenario: A timestamp's accuracy widens the time the signer's certificate must cover
    Given the signer's certificate starts 10 seconds before the signing time
    And the timestamp's accuracy is 60 seconds
    When the plugin is checked
    Then it is refused because "isn't valid at the time the timestamp gives"

  Scenario: A message imprint shorter than 384 bits is refused
    Given the timestamp's message imprint is made with SHA-256
    When the plugin is checked
    Then it is refused because "message imprint isn't a digest of 384 bits or more"

  Scenario: A SHA-3 identifier with NULL parameters is refused
    Given the timestamp's message imprint is made with SHA3-512 and NULL parameters
    When the plugin is checked
    Then it is refused because "message imprint names a digest with parameters RFC 5754 and RFC 8702 don't allow"

  Scenario: A SHA-2 identifier with parameters other than NULL is refused
    Given the timestamp's message imprint identifier has an OCTET STRING as parameters
    When the plugin is checked
    Then it is refused because "message imprint names a digest with parameters RFC 5754 and RFC 8702 don't allow"

  Scenario: A NULL that holds something is refused
    Given the timestamp's message imprint identifier has a NULL that holds an octet
    When the plugin is checked
    Then it is refused because "message imprint names a digest with parameters RFC 5754 and RFC 8702 don't allow"

  Scenario: An attribute digest made with SHA-3 and NULL parameters is refused
    Given the timestamp's attribute digest is made with SHA3-512 and NULL parameters
    When the plugin is checked
    Then it is refused because "attribute digest names a digest with parameters RFC 5754 and RFC 8702 don't allow"

  Scenario: signing-certificate-v2 with SHA-3 and NULL parameters is refused
    Given the timestamp names its authority's certificate with SHA3-512 and NULL parameters
    When the plugin is checked
    Then it is refused because "signing-certificate-v2 names a digest with parameters RFC 5754 and RFC 8702 don't allow"

  Scenario: NULL parameters don't get SHA-256 past the 384-bit floor
    Given the timestamp's attributes are digested with SHA-256
    And the timestamp's attribute digest identifier has NULL parameters
    When the plugin is checked
    Then it is refused because "attribute digest isn't a digest of 384 bits or more"

  Scenario: A SignedData that lists something other than an AlgorithmIdentifier is damaged
    Given the timestamp's SignedData also lists something that isn't an AlgorithmIdentifier
    When the plugin is checked
    Then it is refused as damaged

  Scenario: An attribute digest shorter than 384 bits is refused
    Given the timestamp's attributes are digested with SHA-256
    When the plugin is checked
    Then it is refused because "attribute digest isn't a digest of 384 bits or more"

  Scenario: A digest the SignedData doesn't list is refused
    Given the timestamp's SignedData lists another digest
    When the plugin is checked
    Then it is refused because "doesn't list"

  Scenario: A TSA policy the trust policy doesn't accept is refused
    Given the trust policy accepts only TSA policy "1.2.3.4.5.7"
    When the plugin is checked
    Then it is refused because "isn't one the trust policy accepts"

  Scenario: A critical TSTInfo extension is refused
    Given the timestamp has a critical extension
    When the plugin is checked
    Then it is refused because "critical extension"

  Scenario: Only version 1 TSTInfo is accepted
    Given the timestamp's TSTInfo is version 2
    When the plugin is checked
    Then it is refused because "TSTInfo isn't version 1"

  Scenario: Only version 3 SignedData is accepted
    Given the timestamp's SignedData is version 1
    When the plugin is checked
    Then it is refused because "SignedData isn't version 3"

  Scenario: A timestamp must have exactly one signer
    Given the timestamp has two signers
    When the plugin is checked
    Then it is refused because "exactly one signer"

  Scenario: A wrong content-type attribute is refused
    Given the timestamp's content-type attribute isn't TSTInfo
    When the plugin is checked
    Then it is refused because "content-type attribute isn't TSTInfo"

  Scenario: A wrong message-digest attribute is refused
    Given the timestamp's message-digest attribute is wrong
    When the plugin is checked
    Then it is refused because "message-digest attribute doesn't match"

  Scenario: A signing-certificate-v2 naming another certificate is refused
    Given the timestamp's signing-certificate-v2 names another certificate
    When the plugin is checked
    Then it is refused because "names another certificate"

  Scenario: A timestamp without signing-certificate-v2 is refused
    Given the timestamp has no signing-certificate-v2
    When the plugin is checked
    Then it is refused because "no signing-certificate-v2"

  Scenario: signing-certificate-v2 with SHA-256 written out isn't DER
    Given the timestamp's signing-certificate-v2 writes out SHA-256
    When the plugin is checked
    Then it is refused as damaged

  Scenario: An attribute given twice is refused
    Given the timestamp has its content-type attribute twice
    When the plugin is checked
    Then it is refused because "attribute twice"

  Scenario: An attribute with two values is refused
    Given the timestamp's message-digest attribute has two values
    When the plugin is checked
    Then it is refused because "exactly one value"

  Scenario: Signed attributes out of DER order are damaged
    Given the timestamp's signed attributes are out of DER order
    When the plugin is checked
    Then it is refused as damaged

  Scenario: A timestamp that isn't a ContentInfo is damaged
    Given the timestamp isn't a ContentInfo
    When the plugin is checked
    Then it is refused as damaged

  Scenario: A signature may carry only so many timestamps
    Given a signature may carry at most 1 timestamp
    And the signature carries two timestamps
    When the plugin is checked
    Then it is refused at a limit because "max-timestamps"

  Scenario: A timestamp may carry only so many certificates
    Given a timestamp may carry at most 1 certificate
    When the plugin is checked
    Then it is refused at a limit because "max-token-certificates"

  # The timestamp authority

  Scenario: A timestamp that doesn't carry its authority's certificate is refused
    Given the timestamp carries no certificates
    When the plugin is checked
    Then it is refused because "doesn't carry its authority's certificate"

  Scenario: A timestamp authority that reaches no root for timestamps is refused
    Given no root anchors timestamp authorities
    When the plugin is checked
    Then it is refused because "doesn't reach a trusted root for timestamps"

  Scenario: A timestamp authority under a distrusted root is refused
    Given the trust policy distrusts the main root's certificate
    And the plugin is signed under the spare root
    And the timestamp comes from the authority under the main root
    When the plugin is checked
    Then it is refused because "timestamp's authority isn't trusted"

  Scenario: A timestamp authority whose certificate has expired is refused
    Given the timestamp authority's certificate expired before now
    When the plugin is checked
    Then it is refused because "isn't valid now"

  Scenario: A timestamp authority for plugin signing instead of timestamps is refused
    Given the timestamp authority's extended key usage is only "1.3.6.1.4.1.49974.1.0.1.1.3"
    When the plugin is checked
    Then it is refused because "must be critical and timestamping alone"

  Scenario: A timestamp authority's extended key usage must be critical
    Given the timestamp authority's extended key usage isn't critical
    When the plugin is checked
    Then it is refused because "must be critical and timestamping alone"

  Scenario: A timestamp authority can't be a CA
    Given the timestamp authority's certificate is a CA certificate
    When the plugin is checked
    Then it is refused because "timestamp authority's certificate is a CA certificate"

  Scenario: A timestamp authority's key can't sign certificates
    Given the timestamp authority's key usage also allows signing certificates
    When the plugin is checked
    Then it is refused because "timestamp authority's key usage"

  Scenario: A CA above a timestamp authority must be for timestamping
    Given the timestamp authority's CA lists only plugin signing
    When the plugin is checked
    Then it is refused because "must have a critical extended key usage with timestamping"

  Scenario: A CA without purposes can't vouch for a timestamp authority
    Given the timestamp authority's CA has no extended key usage
    When the plugin is checked
    Then it is refused because "must have a critical extended key usage with timestamping"

  Scenario: A CA that issues plugin signers can't mint a timestamp authority
    Given the timestamp authority is issued by the plugin issuing CA
    When the plugin is checked
    Then it is refused because "timestamp authority's path has pluginArcs"

  Scenario: A timestamp authority with pluginArcs is refused
    Given the timestamp authority's certificate has pluginArcs
    When the plugin is checked
    Then it is refused because "timestamp authority's path has pluginArcs"

  Scenario: A timestamp authority's certificate must cover the time it gives
    Given the timestamp authority's certificate starts after the signing time
    When the plugin is checked
    Then it is refused because "wasn't valid at the time its timestamp gives"

  Scenario: A timestamp carrying two certificates with one subject is refused
    Given the timestamp carries its authority's certificate twice
    When the plugin is checked
    Then it is refused because "two certificates with the same subject"
