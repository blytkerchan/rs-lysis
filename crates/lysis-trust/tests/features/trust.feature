Feature: Accepting a plugin by its signed manifest
  A plugin comes with a signed manifest. Lysis accepts it only when one
  signature's path reaches one of its built-in roots and every check on that
  path passes: signatures, validity, what each certificate may do, the arcs
  each certificate grants, and the owner's trust policy. Roots are
  SLH-DSA-SHA2-256s; everything below them is ML-DSA-87.

  Background:
    Given the test roots, a main one and a spare
    And a manifest for the test plugin

  # What is accepted

  Scenario: A plugin signed under the main root is accepted
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And it may serve "1.3.6.1.4.1.49974.1.0.1.2.99.1.1" and "1.3.6.1.4.1.49974.1.0.1.2.99.2.1"
    And it names its signer's certificate

  Scenario: A plugin signed under the spare root is accepted
    Given the plugin is signed under the spare root
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: Distrusting the main root leaves plugins under the spare root accepted
    Given the trust policy distrusts the main root's key
    And the plugin is signed under the spare root
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: Distrusting the main root leaves plugins signed under it untrusted
    Given the trust policy distrusts the main root's certificate
    When the plugin is checked
    Then it is untrusted because "reaches a trusted built-in root"

  Scenario: Distrusting the main root's key leaves plugins signed under it untrusted
    Given the trust policy distrusts the main root's key
    When the plugin is checked
    Then it is untrusted because "reaches a trusted built-in root"

  Scenario: With the main root distrusted, a plugin signed under both roots is accepted under the spare
    Given the trust policy distrusts the main root's key
    And a second signature under the spare root
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And one signature was ignored because "a root the trust policy distrusts"

  Scenario: A trust policy that allows no root algorithm accepts nothing
    Given the trust policy allows no root algorithm
    When the plugin is checked
    Then it is untrusted because "reaches a trusted built-in root"

  Scenario: A development build trusts a developer's roots beside the built-in ones
    Given a development build with the test roots as developer roots
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: Developer roots follow the rules for roots
    Given a development build with the issuing CA as a developer root
    When the plugin is checked
    Then it is refused because "must be SLH-DSA-SHA2-256s"

  Scenario: A release with no built-in root yet accepts no plugin
    Given only the built-in roots
    When the plugin is checked
    Then it is untrusted because "no built-in root yet"

  Scenario: A path under a sub-CA is accepted when every certificate allows the plugin
    Given a sub-CA under the issuing CA allowed "1.3.6.1.4.1.49974.1.0.1.2.99"
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  # Signatures

  Scenario: A manifest changed after it was signed is refused
    Given the manifest's version number is changed after signing
    When the plugin is checked
    Then it is refused because "doesn't verify"

  Scenario: A signature whose path reaches no root is ignored, and alone it is not enough
    Given the signer's certificate is issued by a CA the manifest doesn't carry
    When the plugin is checked
    Then it is untrusted because "no signature on lysis-test-plugin reaches a trusted built-in root"

  Scenario: A good signature beside one that reaches no root is accepted, and the other is reported
    Given a second signature whose path reaches no root
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3
    And one signature was ignored because "reaches no built-in root"

  Scenario: A good signature beside one that reaches a root but fails is refused
    Given a second signature that reaches the root but is made over another manifest
    When the plugin is checked
    Then it is refused because "doesn't verify"

  Scenario: A signature that names no carried certificate is ignored
    Given the signature names a certificate the manifest doesn't carry
    When the plugin is checked
    Then it is untrusted because "reaches a trusted built-in root"

  Scenario: A signature's algorithm must be its signer's key's
    Given the signature claims to be SLH-DSA-SHA2-256s
    When the plugin is checked
    Then it is refused because "isn't its signer's key algorithm"

  Scenario: A manifest with no signature is refused
    Given the manifest carries no signature
    When the plugin is checked
    Then it is refused because "must carry 1 to 8 signatures"

  Scenario: A manifest with more than eight signatures is refused
    Given the manifest carries nine signatures
    When the plugin is checked
    Then it is refused because "must carry 1 to 8 signatures"

  Scenario: Two signatures by one signer are refused
    Given the manifest carries the same signature twice
    When the plugin is checked
    Then it is refused because "signs twice"

  Scenario: A signerId made with another digest algorithm is refused
    Given the signature's signerId is made with SHA-512
    When the plugin is checked
    Then it is refused because "signerId isn't made with the manifest's digest algorithm"

  # The signer's certificate

  Scenario: A signer certificate that has expired since the plugin was signed is accepted
    Given the signer's certificate expired before now
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: A signer certificate that wasn't valid yet when the plugin was signed is refused
    Given the signer's certificate starts after the signing time
    When the plugin is checked
    Then it is refused because "isn't valid at the time the timestamp gives"

  Scenario: A CA certificate can't sign plugins
    Given the signer's certificate is a CA certificate
    When the plugin is checked
    Then it is refused because "is a CA certificate"

  Scenario: A signer key that may also sign certificates is refused
    Given the signer's key usage also allows signing certificates
    When the plugin is checked
    Then it is refused because "digitalSignature only"

  Scenario: A signer without an extended key usage is refused
    Given the signer's certificate has no extended key usage
    When the plugin is checked
    Then it is refused because "has no extended key usage"

  Scenario: A signer's extended key usage must be critical
    Given the signer's extended key usage isn't critical
    When the plugin is checked
    Then it is refused because "extended key usage isn't critical"

  Scenario: A key for TLS servers can't sign plugins, even with the Lysis purpose beside it
    Given the signer's extended key usage also lists "1.3.6.1.5.5.7.3.1"
    When the plugin is checked
    Then it is refused because "a purpose that isn't Lysis's"

  Scenario: anyExtendedKeyUsage never counts
    Given the signer's extended key usage is only "2.5.29.37.0"
    When the plugin is checked
    Then it is refused because "a purpose that isn't Lysis's"

  Scenario: A signer key below the root must be ML-DSA-87
    Given the signer's certificate carries an SLH-DSA-SHA2-256s key
    When the plugin is checked
    Then it is refused because "SLH-DSA-SHA2-256s key, which isn't allowed there"

  Scenario: A distrusted signer certificate is refused
    Given the trust policy distrusts the signer's certificate
    When the plugin is checked
    Then it is refused because "distrusted by the trust policy"

  Scenario: A signer allowed only to load plugins can't sign them
    Given the signer's extended key usage is only "1.3.6.1.4.1.49974.1.0.1.1.5"
    When the plugin is checked
    Then it is refused because "doesn't allow signing plugins"

  Scenario: A distrusted signer key is refused
    Given the trust policy distrusts the signer's key
    When the plugin is checked
    Then it is refused because "distrusted by the trust policy"

  # The arcs each certificate grants

  Scenario: A certificate without pluginArcs is refused
    Given the signer's certificate has no pluginArcs
    When the plugin is checked
    Then it is refused because "has no pluginArcs"

  Scenario: pluginArcs must be critical
    Given the signer's pluginArcs isn't critical
    When the plugin is checked
    Then it is refused because "pluginArcs extension isn't critical"

  Scenario: A certificate for prep steps alone can't sign a codec
    Given the signer is allowed only "1.3.6.1.4.1.49974.1.0.1.2.99.2" as a subtree
    When the plugin is checked
    Then it is refused because "1.3.6.1.4.1.49974.1.0.1.2.99, which a certificate on its signer's path doesn't allow"

  Scenario: Arcs are compared by whole components
    Given the signer is allowed only "1.3.6.1.4.1.49974.1.0.1.2.9" as a subtree
    When the plugin is checked
    Then it is refused because "doesn't allow (pluginArcs)"

  Scenario: An exact arc allows only that id
    Given the signer is allowed only "1.3.6.1.4.1.49974.1.0.1.2.99" exactly
    When the plugin is checked
    Then it is refused because "1.3.6.1.4.1.49974.1.0.1.2.99.1.1, which a certificate on its signer's path doesn't allow"

  Scenario: Arcs from a sub-CA and its signer never add up
    Given a sub-CA under the issuing CA allowed "1.3.6.1.4.1.49974.1.0.1.2.98"
    When the plugin is checked
    Then it is refused because "doesn't allow (pluginArcs)"

  # Intermediates

  Scenario: An intermediate that isn't a CA is refused
    Given a sub-CA under the issuing CA allowed "1.3.6.1.4.1.49974.1.0.1.2.99"
    And the sub-CA isn't a CA
    When the plugin is checked
    Then it is refused because "isn't a CA"

  Scenario: An intermediate's path length is kept
    Given a sub-CA under the issuing CA allowed "1.3.6.1.4.1.49974.1.0.1.2.99"
    And the issuing CA's path length is 0
    When the plugin is checked
    Then it is refused because "path length"

  Scenario: An intermediate's path length that allows the path is accepted
    Given a sub-CA under the issuing CA allowed "1.3.6.1.4.1.49974.1.0.1.2.99"
    And the issuing CA's path length is 1
    When the plugin is checked
    Then it is accepted as "lysis-test-plugin" version 3

  Scenario: Certificates that name each other in a loop reach no root
    Given the signer's certificate is issued by one of two CAs that issued each other
    When the plugin is checked
    Then it is untrusted because "reaches a trusted built-in root"

  Scenario: An intermediate must be allowed to sign certificates
    Given a sub-CA under the issuing CA allowed "1.3.6.1.4.1.49974.1.0.1.2.99"
    And the sub-CA's key usage is digitalSignature only
    When the plugin is checked
    Then it is refused because "doesn't allow signing certificates"

  Scenario: A path longer than the limit is refused
    Given a sub-CA under the issuing CA allowed "1.3.6.1.4.1.49974.1.0.1.2.99"
    And the longest path below the root is 2 certificates
    When the plugin is checked
    Then it is refused at a limit because "longer than 2 certificates"

  Scenario: A path limit of 0 allows no path
    Given the longest path below the root is 0 certificates
    When the plugin is checked
    Then it is refused at a limit because "longer than 0 certificates"

  Scenario: A certificate that fails its issuer's signature is refused
    Given the signer's certificate signature is damaged
    When the plugin is checked
    Then it is refused because "doesn't verify with its issuer's key"

  # Certificates on their own

  Scenario: An unknown critical extension is refused
    Given the signer's certificate has an unknown critical extension
    When the plugin is checked
    Then it is refused because "unknown critical extension"

  Scenario: Name constraints are refused
    Given the signer's certificate has name constraints
    When the plugin is checked
    Then it is refused because "name constraints or policies"

  Scenario: Certificates older than version 3 are refused
    Given the signer's certificate is version 1
    When the plugin is checked
    Then it is refused because "isn't X.509 version 3"

  Scenario: Two carried certificates with one key are refused
    Given the manifest also carries a second certificate for the signer's key
    When the plugin is checked
    Then it is refused because "two certificates with the same key"

  Scenario: Two carried certificates with one subject are refused
    Given the manifest also carries another certificate with the signer's subject
    When the plugin is checked
    Then it is refused because "two certificates with the same subject"

  Scenario: A manifest may carry only so many certificates
    Given a manifest may carry at most 1 certificate
    When the plugin is checked
    Then it is refused at a limit because "must carry 1 to 1 certificates"

  Scenario: The manifest may not carry a certificate named like a root
    Given the manifest also carries a certificate named like the main root
    When the plugin is checked
    Then it is refused because "named like a built-in root"

  # The manifest itself

  Scenario: A transform outside its plugin's codec and prep arcs is refused
    Given the manifest offers "1.3.6.1.4.1.49974.1.0.1.2.99.3.1"
    When the plugin is checked
    Then it is refused because "isn't in its codec arc"

  Scenario: A plugin id under Vlinder's plugin arc must sit right below it
    Given the manifest's plugin id is "1.3.6.1.4.1.49974.1.0.1.2.99.1" offering "1.3.6.1.4.1.49974.1.0.1.2.99.1.2.1"
    When the plugin is checked
    Then it is refused because "must be one arc under id-lysis-plugin"

  Scenario: A plugin's name must be a file name, so no terminal escapes reach a message
    Given the manifest's name has a terminal escape in it
    When the plugin is checked
    Then it is refused because "name must be 1 to 64"
    And the refusal holds no control character

  Scenario: A plugin's version must be printable ASCII
    Given the manifest's version has a terminal escape in it
    When the plugin is checked
    Then it is refused because "version must be 1 to 64 printable ASCII"
    And the refusal holds no control character

  Scenario: An offer must read the format it writes
    Given the manifest's codec writes format 3
    When the plugin is checked
    Then it is refused because "doesn't read the format version it writes"

  Scenario: An offer must list what it reads in ascending order
    Given the manifest's codec reads formats 2, 1
    When the plugin is checked
    Then it is refused because "ascending"

  Scenario: A plugin for a newer interface needs a newer lysis
    Given the manifest's interface version is 2
    When the plugin is checked
    Then it is unsupported because "needs a newer lysis"

  Scenario: Loaders of unsigned plugins aren't supported yet
    Given the manifest is a loader
    When the plugin is checked
    Then it is unsupported because "loader of unsigned plugins"

  Scenario: The trust policy can ask for a newer build
    Given the trust policy asks for version 4 of the test plugin
    When the plugin is checked
    Then it is refused because "older than the 4 the trust policy asks for"

  Scenario: The trust policy can narrow the digest algorithms
    Given the trust policy allows only SHA-384
    When the plugin is checked
    Then it is refused because "isn't allowed by the trust policy"

  Scenario: A manifest over the size limit is refused before it is read
    Given the largest plugin manifest is 100 octets
    When the plugin is checked
    Then it is refused at a limit because "max-plugin-manifest"

  Scenario: A manifest that isn't DER is refused as damaged
    Given the manifest bytes are cut short
    When the plugin is checked
    Then it is refused as damaged
