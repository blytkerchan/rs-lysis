Feature: Plugin steps in the format
  As a reader of archives that a later lysis may write
  I want each plugin step named by its index in the manifest's table of plugin steps
  So that a file that needs a plugin says which one, and nothing is decoded by the wrong step

  The table counts across the chain of manifests: an index counts from the
  first manifest's first entry, and each manifest lists only the entries it
  adds. A reader without plugins refuses every plugin step, after checking
  that the archive names it correctly; a reader with plugins undoes it and
  checks what each plugin gives back.

  Scenario: An archive written today names no plugin steps
    Given an archive written with "a.txt" holding 65536 bytes of repeated text
    Then the manifest has no table of plugin steps
    And the codec of "a.txt" is a built-in, encoded as an ENUMERATED

  Scenario Outline: A reserved or unknown built-in codec is refused when its file is extracted
    Given a crafted archive
    And its "a.txt" is a blob with the built-in codec value <value>
    And its "b.txt" is a stored blob holding "fine"
    Then opening the archive succeeds
    And extracting "a.txt" fails, saying "<message>"
    And reading "b.txt" gives "fine"
    And listing "a.txt" names its codec "codec <value>"
    And listing "b.txt" names its codec "stored"

    Examples:
      | value | message                                |
      | 3     | OpenZL is the lysis-openzl plugin      |
      | 4     | value 4 (cmix) is reserved             |
      | 7     | needs a newer lysis: the built-in codec value 7 |

  Scenario Outline: The writer names a built-in's implementation and no plugin step's
    Given a new archive using "SHA-2-256"
    When I try to store "x" as a <kind> blob that names <which> implementation
    Then it fails, saying "<message>"

    Examples:
      | kind     | which  | message                                        |
      | built-in | no     | a built-in codec must name its implementation  |
      | built-in | a-long | 1 to 128 octets                                |
      | plugin   | an     | must not name an implementation                |

  Scenario: A blob made by a plugin codec names the plugin it needs
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0; openzl 0.3.0"
    And its "a.txt" is a blob made by plugin step 0
    And its "b.txt" is a stored blob holding "fine"
    Then opening the archive succeeds
    And extracting "a.txt" fails, saying "needs a plugin: one that reads format 1 of 1.3.6.1.4.1.49974.1.0.1.2.2.1.1 (the archive says it was written by lysis-openzl 0.1.0; openzl 0.3.0)"
    And reading "b.txt" gives "fine"
    And listing "a.txt" names its codec "1.3.6.1.4.1.49974.1.0.1.2.2.1.1 format 1"

  Scenario: A plugin codec's blob must not name an implementation of its own
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0 that also names an implementation
    Then extracting "a.txt" fails, saying "names an implementation"

  Scenario: An index past the end of the table is refused as damage
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 1
    Then extracting "a.txt" fails, saying "plugin step 1, but the archive lists 1"
    And listing "a.txt" fails, saying "plugin step 1, but the archive lists 1"

  Scenario: An index counts across the chain of manifests
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And it is appended to
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.2" in format 2 by "lysis-openzl 0.2.0"
    And its "c.txt" is a blob made by plugin step 1
    Then extracting "a.txt" fails, saying "format 1 of 1.3.6.1.4.1.49974.1.0.1.2.2.1.1"
    And extracting "c.txt" fails, saying "format 2 of 1.3.6.1.4.1.49974.1.0.1.2.2.1.2"

  Scenario: An append reuses a content or blob only when its plugin steps resolve
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0"
    And its "good.bin" is a stored blob prepped by plugin step 0
    And its "dangling.bin" is a stored blob prepped by plugin step 4
    And its "codec.bin" is a blob made by plugin step 0
    When I try to append "copy.bin" holding the bytes of the crafted "good.bin"
    Then the append succeeds
    And extracting "copy.bin" fails, saying "needs a plugin: one that reads format 1"
    When I try to append "again.bin" holding the bytes of the crafted "dangling.bin"
    Then it fails, saying "a prep step refers to plugin step 4, but the archive lists 1"
    When I try to append "blob.bin" holding the bytes of the crafted "codec.bin"
    Then it fails, saying "is a prep step, not a codec"

  Scenario: A step id of a kind this version doesn't know is kept, and refused only where it is used
    Given a crafted archive
    And its "a.txt" is a stored blob prepped by a step of an unknown kind
    And its "c.txt" is a blob made by a codec of an unknown kind
    And its "b.txt" is a stored blob holding "fine"
    And it is appended to
    And its "d.txt" is a stored blob holding "also fine"
    Then opening the archive succeeds
    And extracting "a.txt" fails, saying "needs a newer lysis: a prep step of a kind this version doesn't know"
    And extracting "c.txt" fails, saying "needs a newer lysis: a codec of a kind this version doesn't know"
    And listing "c.txt" names its codec "an unknown codec"
    And reading "b.txt" gives "fine"
    And reading "d.txt" gives "also fine"

  Scenario: An entry listed twice in the chain is refused
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And it is appended to
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    Then opening the archive fails, saying "lists the same plugin step twice"

  Scenario: A prep step can't be used as a codec, nor a codec as a prep step
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0"
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And its "b.txt" is a stored blob prepped by plugin step 1
    Then extracting "a.txt" fails, saying "is a prep step, not a codec"
    And extracting "b.txt" fails, saying "is a codec, not a prep step"

  Scenario Outline: A malformed table of plugin steps is refused when the archive is opened
    Given a crafted archive
    And its table <entry>
    Then opening the archive fails, saying "<message>"

    Examples:
      | entry                                                                                      | message                       |
      | is empty                                                                                   | an empty table of plugin steps |
      | lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 0 by "lysis-openzl 0.1.0"  | format version 0              |
      | lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by ""                    | 1 to 128 octets               |
      | lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-ozé 0.1.0"     | printable ASCII               |
      | lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.3.1" in format 1 by "lysis-openzl 0.1.0"  | outside its plugin's codec and prep arcs |
      | lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2" in format 1 by "lysis-openzl 0.1.0"      | outside its plugin's codec and prep arcs |

  Scenario: An implementation string longer than 128 octets is refused
    Given a crafted archive
    And its table lists a plugin step whose implementation is 129 octets long
    Then opening the archive fails, saying "1 to 128 octets"

  Scenario Outline: Reserved and unknown built-in prep steps are refused when their file is extracted
    Given a crafted archive
    And its "a.txt" is a stored blob prepped by the built-in prep value <value>
    Then opening the archive succeeds
    And extracting "a.txt" fails, saying "<message>"

    Examples:
      | value | message                                |
      | 1     | preflate is the lysis-preflate plugin  |
      | 3     | value 3 is reserved                    |
      | 9     | needs a newer lysis: the built-in prep value 9 |

  Scenario: A prep step made by a plugin names the plugin it needs
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0; preflate-rs 0.7.6"
    And its "a.txt" is a stored blob prepped by plugin step 0
    Then extracting "a.txt" fails, saying "needs a plugin: one that reads format 1 of 1.3.6.1.4.1.49974.1.0.1.2.1.2.1 (the archive says it was written by lysis-preflate 0.1.0; preflate-rs 0.7.6)"

  Scenario Outline: A content's prep steps must agree with its sizes
    Given a crafted archive
    And its "a.txt" is a stored blob prepped by the built-in prep value 1
    And that content <change>
    Then opening the archive fails, saying "<message>"

    Examples:
      | change                                       | message                                  |
      | has no prepped size                          | has prep steps but no prepped size       |
      | has a prepped size one more than its last step's | last prep step's size isn't its prepped size |
      | has no prep steps but keeps its prepped size | has a prepped size but no prep steps     |
      | has a built-in prep step with no implementation | a built-in prep step must name its implementation |
      | has a plugin prep step with an implementation | a plugin prep step must not name an implementation |

  Scenario: With plugins, a blob made by a plugin codec is undone by its plugin
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And the reader has plugins that undo every step faithfully
    Then extracting "a.txt" gives its crafted bytes
    And the plugins were asked to undo "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" format 1 as "a codec" into 18 octets
    And verifying the archive with the plugins succeeds

  Scenario: With plugins, a prep step is undone after the codec
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0"
    And its "good.bin" is a stored blob prepped by plugin step 0
    And the reader has plugins that undo every step faithfully
    Then extracting "good.bin" gives its crafted bytes
    And the plugins were asked to undo "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" format 1 as "a prep step" into 21 octets

  Scenario: A plugin's answer that isn't the blob is caught by its digest
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And the reader has plugins that change one octet of what they undo
    Then extracting "a.txt" fails, saying "digest mismatch: a blob a plugin decoded"

  Scenario: A prep step's answer that isn't the file is caught by its digest
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0"
    And its "good.bin" is a stored blob prepped by plugin step 0
    And the reader has plugins that change one octet of what they undo
    Then extracting "good.bin" fails, saying "digest mismatch: a restored file"

  Scenario: A plugin's own failure is reported
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And the reader has plugins that fail, saying "it broke"
    Then extracting "a.txt" fails, saying "a plugin failed: it broke"

  Scenario: A damaged index is still damage with plugins
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 1
    And the reader has plugins that undo every step faithfully
    Then extracting "a.txt" fails, saying "plugin step 1, but the archive lists 1"
    And the plugins were asked nothing

  Scenario: What a plugin step would hold in memory is bounded by a reader limit
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "big.bin" is a 2000-octet blob made by plugin step 0
    And the reader has plugins that undo every step faithfully
    And the reader's plugin stream limit is 1024 octets
    Then extracting "big.bin" fails, saying "max-plugin-stream"
    And the plugins were asked nothing

  Scenario: With plugins, a file that needs none is read as before
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And its "b.txt" is a stored blob holding "plain"
    And the reader has plugins that undo every step faithfully
    Then extracting "b.txt" gives "plain"
    And the plugins were asked nothing

  Scenario: With plugins, a plugin codec's blob must still not name an implementation
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0 that also names an implementation
    And the reader has plugins that undo every step faithfully
    Then extracting "a.txt" fails, saying "names an implementation"
    And the plugins were asked nothing

  Scenario: With plugins, a built-in prep step this version lacks is still refused
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And that content is also prepped by the built-in prep value 3
    And the reader has plugins that undo every step faithfully
    Then extracting "a.txt" fails, saying "value 3 is reserved"
    And the plugins were asked nothing

  Scenario: Prep steps are undone from the last
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0"
    And its "good.bin" is a stored blob prepped by plugin step 0
    And that content is prepped again by plugin step 0
    And the reader has plugins that undo every step faithfully
    Then extracting "good.bin" gives its crafted bytes
    And the plugins were asked 2 times

  Scenario: A plugin's answer of the wrong size is refused
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And its "good.bin" is a stored blob prepped by plugin step 1
    And the reader has plugins that drop the last octet of what they undo
    Then extracting "a.txt" fails, saying "digest mismatch: a blob a plugin decoded"
    And extracting "good.bin" fails, saying "a prep step a plugin undid gave the wrong size"

  Scenario Outline: With plugins, a content whose parts don't add up to its size is damage
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And that content says it is 1 octet <longer>
    And the reader has plugins that undo every step faithfully
    Then extracting "a.txt" fails, saying "<message>"
    And the plugins were asked nothing

    Examples:
      | longer  | message                          |
      | longer  | add up to less than its size     |
      | shorter | add up to more than its size     |

  Scenario: A plugin a content needs is missing before any other plugin runs
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And that content is also prepped by plugin step 1
    And the reader has plugins for codecs only
    Then extracting "a.txt" fails, saying "no plugin reads 1.3.6.1.4.1.49974.1.0.1.2.1.2.1"
    And the plugins were asked nothing

  Scenario: A content of several parts mixes plugin and built-in parts
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.2.1.1" in format 1 by "lysis-openzl 0.1.0"
    And its "a.txt" is a blob made by plugin step 0
    And that content goes on with a stored part holding "plain"
    And that content uses its first part again
    And the reader has plugins that undo every step faithfully
    Then extracting "a.txt" gives "the bytes of a.txtplainthe bytes of a.txt"
    And the plugins were asked 2 times
    And verifying the archive with the plugins succeeds

  Scenario: An empty file can have a plugin prep step
    Given a crafted archive
    And its table lists the plugin step "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" in format 1 by "lysis-preflate 0.1.0"
    And its "empty" is an empty stored blob prepped by plugin step 0
    And the reader has plugins that undo every step faithfully
    Then extracting "empty" gives ""
    And the plugins were asked to undo "1.3.6.1.4.1.49974.1.0.1.2.1.2.1" format 1 as "a prep step" into 0 octets
