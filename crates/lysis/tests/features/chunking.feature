Feature: Block-level deduplication with content-defined chunks
  A writer cuts every stream at or above the chunk threshold into chunks
  with FastCDC (the fastcdc crate's v2020 chunker), so two files that share
  long runs of octets store those runs once. The codecs race once on the
  whole stream; the winner then compresses each new chunk on its own, and a
  chunk it makes bigger is stored as it is. A chunk already in the archive
  is reused. When every chunk of a file is already there, the file is not
  raced at all. The manifest records the chunker, its version and its sizes.
  These scenarios use small sizes, so the files stay small.

  Background:
    Given a new archive chunking files of at least 65536 octets into chunks of 4096 to 32768 octets, 8192 on average

  Scenario: A file under the threshold is one part
    When I add "small.bin" holding 65535 random bytes
    And I finish the new archive
    Then the content of "small.bin" has 1 part
    And the manifest records no chunking
    And extracting "small.bin" gives back what was added

  Scenario: A file at the threshold is cut into chunks that round-trip
    When I add "big.bin" holding 262144 random bytes
    And I finish the new archive
    Then the content of "big.bin" has more than 8 parts, none longer than 32768 octets
    And the parts of "big.bin" add up to 262144 octets
    And the manifest records FastCDC 2020 by "fastcdc 5.0.0" with a threshold of 65536 and chunks of 4096, 8192 and 32768 octets
    And the report says "big.bin" was cut into as many chunks as it has parts, all new
    And the report says every content was checked after writing
    And extracting "big.bin" gives back what was added
    And verifying the archive succeeds

  Scenario: Two files that share a long run store it once
    When I add "a.bin" holding 262144 random bytes
    And I add "b.bin" holding 40000 other random bytes, then the bytes of "a.bin"
    And I finish the new archive
    Then the report says "b.bin" reused at least 20 chunks
    And extracting "a.bin" gives back what was added
    And extracting "b.bin" gives back what was added

  Scenario: A few octets inserted in the middle leave most chunks as they were
    When I add "a.bin" holding 262144 random bytes
    And I add "b.bin" holding the bytes of "a.bin" with 7 octets inserted at 131072
    And I finish the new archive
    Then the report says "b.bin" reused all but at most 3 of its chunks
    And extracting "b.bin" gives back what was added

  Scenario: A file whose every chunk is already in the archive is not raced
    When I add "a.bin" holding 524288 random bytes
    And I finish the new archive
    And I append "b.bin" holding the first 16 chunks of "a.bin"
    Then the report says every chunk of "b.bin" was already in the archive
    And the content of "b.bin" has 16 parts
    And extracting "b.bin" gives back what was added

  Scenario: A file exactly at the threshold is cut
    When I add "edge.bin" holding 65536 random bytes
    And I finish the new archive
    Then the content of "edge.bin" has more than 1 part
    And the parts of "edge.bin" add up to 65536 octets

  Scenario: A file whose chunks are all there is never shown to the prep plugins
    When I add "a.bin" holding 524288 random bytes
    And I finish the new archive
    And I append "b.bin" holding the first 16 chunks of "a.bin", with prep plugins that work
    Then the report says every chunk of "b.bin" was already in the archive
    And the prep plugins were asked nothing

  Scenario: An append with the default options cuts with the sizes the archive records
    When I add "a.bin" holding 262144 random bytes
    And I finish the new archive
    And I append "b.bin" holding the bytes of "a.bin" with 7 octets inserted at 131072, with the default options
    Then the manifest records FastCDC 2020 by "fastcdc 5.0.0" with a threshold of 65536 and chunks of 4096, 8192 and 32768 octets
    And the report says "b.bin" reused all but at most 3 of its chunks
    And extracting "b.bin" gives back what was added

  Scenario: The report says which recorded sizes an append adopted
    When I add "a.bin" holding 262144 random bytes
    And I finish the new archive
    And I append "b.bin" holding the bytes of "a.bin" with 7 octets inserted at 131072, with the default options
    Then the report says the append adopted a threshold of 65536 and chunks of 4096, 8192 and 32768 octets

  Scenario: An append with other chunk sizes uses and records them, and says so
    When I add "a.bin" holding 262144 random bytes
    And I finish the new archive
    And I append "b.bin" holding the bytes of "a.bin" with 7 octets inserted at 131072, chunking files of at least 65536 octets into chunks of 2048 to 16384 octets, 4096 on average
    Then the manifest records FastCDC 2020 by "fastcdc 5.0.0" with a threshold of 65536 and chunks of 2048, 4096 and 16384 octets
    And the report says new chunks won't line up with the archive's, cut at 4096, 8192 and 32768 octets
    And extracting "b.bin" gives back what was added

  Scenario: An append with chunking off says new chunks won't line up
    When I add "a.bin" holding 262144 random bytes
    And I finish the new archive
    And I append "b.bin" holding the bytes of "a.bin" with 7 octets inserted at 131072, with chunking off
    Then the content of "b.bin" has 1 part
    And the report says new chunks won't line up with the archive's, cut at 4096, 8192 and 32768 octets

  Scenario: An append with the sizes the archive records says nothing about them
    When I add "a.bin" holding 262144 random bytes
    And I finish the new archive
    And I append "b.bin" holding the bytes of "a.bin" with 7 octets inserted at 131072, chunking files of at least 65536 octets into chunks of 4096 to 32768 octets, 8192 on average
    Then the report says nothing about the chunk sizes

  Scenario: Repeated chunks within one file are stored once
    When I add "notes.txt" holding 1048576 bytes of repeated text
    And I finish the new archive
    Then the archive stores fewer blobs than "notes.txt" has parts
    And extracting "notes.txt" gives back what was added

  Scenario: A chunk the winning codec makes bigger is stored as it is
    When I add "mixed.bin" holding 131072 bytes of repeated text, then 65536 random bytes, then 131072 bytes of repeated text
    And I finish the new archive
    Then some chunks of "mixed.bin" are kept with the codec "stored" and some with another codec
    And extracting "mixed.bin" gives back what was added

  Scenario: Damage to one chunk is found when the file is read
    When I add "big.bin" holding 262144 random bytes
    And I finish the new archive
    And one byte in the middle of the payload for "big.bin" is changed
    Then extracting "big.bin" fails, saying "digest"

  Scenario: A prepped stream is chunked, not the file
    Given a new archive with prep plugins that work, chunking files of at least 65536 octets into chunks of 4096 to 32768 octets, 8192 on average
    When I add "a.zip" holding 200000 octets a prep step can shrink
    And I finish the new archive
    Then the content of "a.zip" is prepped by plugin step 0 into 200000 octets
    And the content of "a.zip" has more than 1 part
    And extracting "a.zip" with the prep plugins gives back what was added

  Scenario: With chunking off, a large file is one part
    Given a new archive with chunking off
    When I add "big.bin" holding 262144 random bytes
    And I finish the new archive
    Then the content of "big.bin" has 1 part
    And the manifest records no chunking

  Scenario Outline: Chunk sizes the chunker can't take are refused
    When I try to start an archive chunking files of at least <threshold> octets into chunks of <min> to <max> octets, <avg> on average
    Then starting the archive fails, saying "<why>"
    Examples:
      | threshold | min     | avg     | max      | why                                                    |
      | 65536     | 32      | 8192    | 32768    | the smallest chunk must be 64 octets to 1 MiB          |
      | 65536     | 2097152 | 2097152 | 4194304  | the smallest chunk must be 64 octets to 1 MiB          |
      | 65536     | 4096    | 128     | 32768    | the average chunk must be 256 octets to 4 MiB          |
      | 65536     | 4096    | 8388608 | 16777216 | the average chunk must be 256 octets to 4 MiB          |
      | 65536     | 64      | 256     | 512      | the largest chunk must be 1 KiB to 16 MiB              |
      | 65536     | 4096    | 8192    | 33554432 | the largest chunk must be 1 KiB to 16 MiB              |
      | 65536     | 8192    | 4096    | 32768    | chunk sizes must satisfy min <= avg <= max             |
      | 65536     | 4096    | 65536   | 32768    | chunk sizes must satisfy min <= avg <= max             |
      | 0         | 4096    | 8192    | 32768    | the chunk threshold must be at least 1 octet           |
      | 65536     | 4097    | 8192    | 32768    | chunk sizes must be even                               |
      | 65536     | 4096    | 8193    | 32768    | chunk sizes must be even                               |
      | 65536     | 4096    | 8192    | 32767    | chunk sizes must be even                               |
      | 65536     | 64      | 256     | 16777216 | the largest chunk can be at most 64 times the smallest |
