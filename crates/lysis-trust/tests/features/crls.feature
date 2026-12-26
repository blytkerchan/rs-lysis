Feature: Revocation of plugin signers against the signing time
  Revocation comes from CRL files, without the network: those the manifest
  bundles and those Lysis is given (from the plugin's folder and the
  config). For each certificate on a path, the CRL from its issuer with the
  highest cRLNumber decides. With a timestamp, a signer's CRL must have been
  issued at least the grace period (7 days) after the signing time, and the
  timestamp authority's CRL any time after it; a certificate revoked before
  the signing time is refused, and one revoked after it isn't. A CRL past its
  next update still counts, with a warning (Ronald, 2026-12-25: "I would
  warn for staleness. I wouldn't put a limit on it, and I wouldn't refuse a
  CRL because it's stale"). Only complete, direct, version 2 CRLs are
  accepted.

  Background:
    Given the test roots, a main one and a spare
    And a manifest for the test plugin

  # What is accepted

  Scenario: A signer revoked after the plugin was signed is accepted
    Given the issuing CA revoked the signer's certificate 1 day after the signing time
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A key compromise dated after the signing time is accepted
    Given the issuing CA revoked the signer's key as compromised from 1 day after the signing time
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: Without required CRLs, a plugin with none is accepted
    Given the trust policy doesn't require CRLs
    And the manifest bundles no CRLs
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: Without required CRLs, a revocation a stale CRL lists still counts
    Given the trust policy doesn't require CRLs
    And the issuing CA's only CRL, issued 1 day after the signing time, revokes the signer's certificate from 1 day before it
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: A CRL that keeps expired certificates may be issued after the signer expired
    Given the signer's certificate expired 2 days before now
    And the issuing CA's newest CRL keeps expired certificates
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  # Revoked

  Scenario: A signer revoked before the plugin was signed is refused
    Given the issuing CA revoked the signer's certificate 1 day before the signing time
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: A key compromise without a date counts from the certificate's start
    Given the issuing CA revoked the signer's key as compromised 1 day after the signing time
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: An invalidity date before the signing time counts, whenever the revocation was
    Given the issuing CA revoked the signer's certificate 1 day after the signing time, invalid from 1 day before it
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: An issuing CA revoked by its root before the plugin was signed is refused
    Given the main root revoked the issuing CA 1 day before the signing time
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: A CRL Lysis is given counts beside the bundled ones
    Given Lysis is given a CRL in which the issuing CA revoked the signer's certificate 1 day before the signing time
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: The CRL with the highest number decides
    Given the issuing CA revoked the signer's certificate 1 day before the signing time
    And the issuing CA's CRL number 3 revokes nothing
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A timestamp authority revoked after the signing time still vouches for it
    Given the TSA CA revoked the timestamp authority's certificate 1 day after the signing time
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A timestamp authority revoked before the signing time is refused
    Given the TSA CA revoked the timestamp authority's certificate 1 day before the signing time
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: A timestamp authority's key compromise refuses every timestamp it made, whatever its date
    Given the TSA CA revoked the timestamp authority's key as compromised, invalid from 1 day after the signing time
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: A timestamp authority's key compromise without a date refuses every timestamp it made
    Given the TSA CA revoked the timestamp authority's key as compromised 1 day after the signing time
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: A key compromise listed after the signer expired still counts
    Given the signer's certificate expired 2 days before now
    And the issuing CA's CRL number 2, issued 8 days after the signing time, revokes nothing
    And the issuing CA's CRL number 3, issued after the signer expired, revokes its key as compromised
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  Scenario: Two different CRLs with the same number are refused
    Given the issuing CA's CRL number 1 revokes the signer's certificate from 1 day before the signing time
    When the plugin is checked
    Then it is refused because "same cRLNumber"

  Scenario: A newer CRL that dropped an expired signer doesn't hide an older revocation
    Given the trust policy doesn't require CRLs
    And the signer's certificate expired 2 days before now
    And the issuing CA's CRL number 2, issued 8 days after the signing time, revokes the signer's certificate from 1 day before it
    And the issuing CA's CRL number 3 revokes nothing
    When the plugin is checked
    Then it is refused because "revoked before the signature was made"

  # Which CRLs count

  Scenario: A current CRL gives no warning
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And it gives no warning

  Scenario: A signer's CRL past its next update still counts, with a warning
    Given the issuing CA's only CRL, issued 8 days after the signing time, expired 1 day before now
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And it warns that "a CRL for the signer's path is past its next update"

  Scenario: A timestamp authority's CRL past its next update still counts, with a warning
    Given the TSA CA's only CRL, issued 1 day after the signing time, expired 1 day before now
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And it warns that "a CRL for the timestamp authority's path is past its next update"

  Scenario: A CRL that gives no next update still counts, with a warning
    Given the TSA CA's only CRL, issued 1 day after the signing time, has no next update
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And it warns that "the timestamp authority's path is past its next update or gives none"

  Scenario: A stale CRL with a current newer one beside it gives no warning
    Given the signer's certificate expired 2 days before now
    And the issuing CA's CRL number 2, issued 8 days after the signing time, expired 3 days before now
    And the issuing CA's CRL number 3, issued after the signer expired, revokes nothing
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And it gives no warning

  Scenario: Stale CRLs give one warning for each path
    Given the main root's CRL number 2, issued 8 days after the signing time, expired 1 day before now
    And the issuing CA's only CRL, issued 8 days after the signing time, expired 1 day before now
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And it gives 2 warnings, one for "the signer's path" and one for "the timestamp authority's path"

  Scenario: A CRL dated in the future doesn't count
    Given the TSA CA's only CRL was issued 2 days after now
    When the plugin is checked
    Then it is refused because "dated in the future"

  Scenario: A timestamp authority's CRL issued just after the signing time counts
    Given the TSA CA's only CRL was issued 1 hour after the signing time
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A timestamp authority's CRL issued before the signing time doesn't count
    Given the TSA CA's only CRL was issued 1 hour before the signing time
    When the plugin is checked
    Then it is refused because "the timestamp authority's path was issued before the signing time"

  Scenario: A plugin without CRLs is refused
    Given the manifest bundles no CRLs
    When the plugin is checked
    Then it is refused because "no CRL from a certificate's issuer"

  Scenario: A plugin signed just now waits for CRLs issued after it
    Given the timestamp is 0 seconds after now
    When the plugin is checked
    Then it is refused because "issued before the signing time"

  Scenario: A CRL issued too soon after the signing time doesn't count
    Given the issuing CA's only CRL was issued 1 day after the signing time
    When the plugin is checked
    Then it is refused because "too soon after the signing time"

  Scenario: The grace period is configurable
    Given the issuing CA's only CRL was issued 1 day after the signing time
    And the CRL grace period is 1 hour
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A CRL whose signature fails doesn't count
    Given the issuing CA's only CRL has a damaged signature
    When the plugin is checked
    Then it is refused because "no CRL from a certificate's issuer"

  Scenario: A CRL issued after the signer expired must keep expired certificates
    Given the signer's certificate expired 2 days before now
    When the plugin is checked
    Then it is refused because "expiredCertsOnCRL"

  Scenario: expiredCertsOnCRL keeps only certificates that expired after its date
    Given the signer's certificate expired 2 days before now
    And the issuing CA's newest CRL keeps only certificates that expired after it was issued
    When the plugin is checked
    Then it is refused because "none keeps expired certificates"

  Scenario: Without a timestamp, the CRL must be current now
    Given the trust policy doesn't require timestamps
    And the signature has no timestamp
    And the issuing CA's only CRL expired 1 day before now
    When the plugin is checked
    Then it is refused because "isn't current"

  Scenario: Without a timestamp, a CRL with no next update isn't current
    Given the trust policy doesn't require timestamps
    And the signature has no timestamp
    And the issuing CA's only CRL has no next update
    When the plugin is checked
    Then it is refused because "isn't current"

  Scenario: Only so many CRLs are considered
    Given at most 2 CRLs are considered
    When the plugin is checked
    Then it is refused at a limit because "max-crls"

  # What a CRL may be

  Scenario: A delta CRL is refused
    Given the manifest bundles a delta CRL
    When the plugin is checked
    Then it is refused because "delta CRL"

  Scenario: A CRL with an issuing distribution point is refused
    Given the manifest bundles a CRL with an issuing distribution point
    When the plugin is checked
    Then it is refused because "issuing distribution point"

  Scenario: An indirect CRL is refused
    Given the manifest bundles a CRL with an entry for another issuer
    When the plugin is checked
    Then it is refused because "indirect CRL"

  Scenario: A CRL without a number is refused
    Given the manifest bundles a CRL without a number
    When the plugin is checked
    Then it is refused because "no cRLNumber"

  Scenario: A version 1 CRL is refused
    Given the manifest bundles a version 1 CRL
    When the plugin is checked
    Then it is refused as damaged

  Scenario: A CRL with an unknown critical extension is refused
    Given the manifest bundles a CRL with an unknown critical extension
    When the plugin is checked
    Then it is refused because "unknown critical extension"

  Scenario: A CRL entry with an unknown critical extension is refused
    Given the manifest bundles a CRL with an entry with an unknown critical extension
    When the plugin is checked
    Then it is refused because "entry has an unknown critical extension"

  Scenario: A CRL whose two algorithms differ is refused
    Given the manifest bundles a CRL whose outer algorithm is SLH-DSA-SHA2-256s
    When the plugin is checked
    Then it is refused because "two signature algorithms differ"

  Scenario: Something bundled as a CRL that isn't one is damaged
    Given the manifest bundles something that isn't a CRL
    When the plugin is checked
    Then it is refused as damaged
