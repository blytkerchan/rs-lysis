Feature: The preflate prep step
  lysis-preflate finds the deflate streams in gzip, ZIP and PNG files by
  reading each format's own structure, and replaces each stream it can
  rebuild exactly with its inflated text and the corrections that rebuild
  it. Undoing the step gives back the original file, byte for byte. The
  prepped stream is a DER header listing the parts, then every part's bytes
  in file order.

  Scenario: The plugin's hello says what it offers
    Then the plugin's impl starts with "lysis-preflate "
    And the plugin's impl names "preflate-rs 0.7.6"
    And the plugin offers the preflate prep step writing format 1 and reading format 1
    And the preflate prep step's expansion bound is 1032

  Scenario Outline: It takes gzip, ZIP and PNG files by their first octets
    Then the plugin takes a stream named "<name>" starting with <head>
    Examples:
      | name       | head                    |
      | a.gz       | 1f 8b 08                |
      | a.zip      | 50 4b 03 04             |
      | report.docx | 50 4b 03 04            |
      | a.png      | 89 50 4e 47 0d 0a 1a 0a |

  Scenario: It doesn't take other files
    Then the plugin doesn't take a stream named "a.txt" starting with 68 65 6c 6c 6f
    And the plugin doesn't take a stream named "a.gz" starting with 1f 8b

  Scenario Outline: A gzip file round-trips at every compression level
    Given a gzip file of 200000 octets of text compressed at level <level>
    When the file is prepped
    Then the prepped stream holds the inflated text
    And undoing it gives the original file
    Examples:
      | level |
      | 0     |
      | 1     |
      | 6     |
      | 9     |

  Scenario: A gzip file with a name, a comment, an extra field and a header CRC round-trips
    Given a gzip file of 50000 octets of text with every optional header field
    When the file is prepped
    Then the prepped stream holds the inflated text
    And undoing it gives the original file

  Scenario: A gzip file of two members round-trips
    Given a gzip file of two members of 30000 octets of text each
    When the file is prepped
    Then the prepped stream has 2 deflate parts
    And undoing it gives the original file

  Scenario: Octets after the last gzip member are kept as they are
    Given a gzip file of 30000 octets of text followed by "trailing junk"
    When the file is prepped
    Then the prepped stream has 1 deflate part
    And undoing it gives the original file

  Scenario: A ZIP with stored and deflated entries round-trips
    Given a ZIP holding a stored entry and 2 deflated entries of 40000 octets of text
    When the file is prepped
    Then the prepped stream has 2 deflate parts
    And undoing it gives the original file

  Scenario: A ZIP whose entries use data descriptors round-trips
    Given a ZIP holding 2 deflated entries of 40000 octets of text with data descriptors
    When the file is prepped
    Then the prepped stream has 2 deflate parts
    And undoing it gives the original file

  Scenario: An encrypted ZIP entry is kept as it is
    Given a ZIP holding an encrypted entry and 1 deflated entry of 40000 octets of text
    When the file is prepped
    Then the prepped stream has 1 deflate part
    And undoing it gives the original file

  Scenario: A PNG whose image data spans several chunks round-trips
    Given a PNG of 256 by 256 pixels with its image data in chunks of 8192 octets
    When the file is prepped
    Then the prepped stream has 1 deflate part
    And undoing it gives the original file

  Scenario: A file with no deflate stream it can use is declined
    Given a file holding "just some text"
    When the file is prepped
    Then the plugin declines it

  Scenario: A cut-short gzip file is declined
    Given a gzip file of 50000 octets of text cut short by 1000 octets
    When the file is prepped
    Then the plugin declines it

  Scenario: A prepped stream past the output limit is declined
    Given a gzip file of 200000 octets of text compressed at level 9
    And an output limit of 100000 octets
    When the file is prepped
    Then the plugin declines it

  Scenario: The plugin says how much memory undoing needs
    Given a gzip file of 200000 octets of text compressed at level 6
    When the file is prepped
    Then undoing it needs at least the prepped and original sizes together

  Scenario: The memory the plugin asks for is enough for text that is all literals
    Given lysis-preflate installed and signed with the test roots
    And a gzip file of 40000000 random letters compressed at level 6
    When the file is prepped
    Then undoing it through the installed plugin with only the memory it asks for gives the original file

  Scenario: Params the plugin didn't write are refused
    Then asking how much memory undoing params "not der" needs fails

  Scenario Outline: A damaged prepped stream is refused, never a crash
    Given a gzip file of 200000 octets of text compressed at level 6
    When the file is prepped
    And the prepped stream is damaged by <damage>
    Then undoing it fails, saying "<why>"
    Examples:
      | damage                        | why                                   |
      | cutting its header short      | another part count than the header    |
      | cutting its body short        | lengths don't add up                  |
      | adding an octet to its body   | lengths don't add up                  |
      | changing a part's text length | lengths don't add up                  |
      | changing its corrections      | deflate stream                        |
      | changing its format version   | which this plugin doesn't read        |
      | changing the original size    | another size for the original         |
      | changing the params           | past what the params say              |
      | changing its part count       | another part count than the header    |
      | changing its prepped size     | another size for the prepped stream   |

  Scenario: The signed plugin round-trips a file through the host in the sandbox
    Given lysis-preflate installed and signed with the test roots
    And a gzip file of 100000 octets of text compressed at level 6
    When the host preps the file through the installed plugin
    Then the host's prepped stream holds the inflated text
    And undoing it through the installed plugin gives the original file
