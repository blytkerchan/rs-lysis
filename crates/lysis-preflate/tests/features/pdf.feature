Feature: The preflate PDF prep step
  lysis-preflate's second prep step finds a PDF's FlateDecode streams by
  scanning the file, not by parsing its cross-reference table, so a damaged
  or updated PDF still works. Each stream is zlib: its two header octets
  and its checksum are kept, and preflate rebuilds the deflate stream in
  between. A stream preflate can't rebuild exactly stays as it is. The
  prepped stream has the same layout as the deflate step's, as format 1 of
  its own step.

  Scenario: The plugin offers the PDF step
    Then the plugin offers the PDF prep step writing format 1 and reading format 1
    And the PDF prep step's expansion bound is 1032

  Scenario: Each step takes only its own files
    Then the PDF step takes a stream named "a.pdf" starting with "%PDF-1.7"
    And the PDF step takes a stream named "scan.pdf" starting with "junk before it %PDF-1.4"
    And the PDF step doesn't take a stream named "a.gz" starting with "\x1f\x8b\x08"
    And the PDF step doesn't take a stream named "a.txt" starting with "PDF-1.7 is not a header"
    And the deflate step doesn't take a stream named "a.pdf" starting with "%PDF-1.7"

  Scenario: A PDF with three text streams round-trips
    Given a PDF with 3 FlateDecode streams of 30000 octets of text
    When the file is prepped by the PDF step
    Then the prepped stream has 3 deflate parts
    And undoing it with the PDF step gives the original file

  Scenario Outline: A stream written <how> round-trips
    Given a PDF with a FlateDecode stream of 30000 octets of text <how>
    When the file is prepped by the PDF step
    Then the prepped stream has 1 deflate part
    And undoing it with the PDF step gives the original file
    Examples:
      | how                                    |
      | with an indirect length                |
      | with its filter in an array            |
      | with decode params in a nested dictionary |
      | with CRLF after the stream keyword     |
      | as an object stream                    |
      | at compression level 1                 |
      | at compression level 9                 |

  Scenario: A stream whose filter isn't FlateDecode is kept as it is
    Given a PDF with a DCTDecode stream and a FlateDecode stream of 30000 octets of text
    When the file is prepped by the PDF step
    Then the prepped stream has 1 deflate part
    And undoing it with the PDF step gives the original file

  Scenario: A PDF cut short in its second stream keeps the first
    Given a PDF with 2 FlateDecode streams of 30000 octets of text, cut short in the second
    When the file is prepped by the PDF step
    Then the prepped stream has 1 deflate part
    And undoing it with the PDF step gives the original file

  Scenario: An encrypted PDF is declined
    Given an encrypted PDF with 2 FlateDecode streams of 30000 octets of text
    When the file is prepped by the PDF step
    Then the plugin declines it

  Scenario: A PDF with no FlateDecode stream is declined
    Given a PDF with a DCTDecode stream only
    When the file is prepped by the PDF step
    Then the plugin declines it

  Scenario: Each step declines the other's files
    Given a PDF with 3 FlateDecode streams of 30000 octets of text
    When the file is prepped
    Then the plugin declines it
    Given a gzip file of 30000 octets of text compressed at level 6
    When the file is prepped by the PDF step
    Then the plugin declines it

  Scenario: The signed plugin round-trips a PDF through the host in the sandbox
    Given lysis-preflate installed and signed with the test roots
    And a PDF with 3 FlateDecode streams of 30000 octets of text
    When the host preps the file with the PDF step through the installed plugin
    Then the host's prepped stream holds the inflated text
    And undoing it with the PDF step through the installed plugin gives the original file
