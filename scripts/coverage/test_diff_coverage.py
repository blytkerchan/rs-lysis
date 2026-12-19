"""Tests for diff_coverage.py. Run: python3 -m unittest discover -s scripts/coverage"""

import unittest

import diff_coverage as dc

DIFF = """\
diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -1,0 +2,3 @@ fn x() {
+one
+two
+three
@@ -9 +12 @@
+changed
diff --git a/src/gone.rs b/src/gone.rs
--- a/src/gone.rs
+++ /dev/null
@@ -1,2 +0,0 @@
-x
-y
diff --git a/src/new.rs b/src/new.rs
--- /dev/null
+++ b/src/new.rs
@@ -0,0 +1 @@
+only
"""

LCOV = """\
SF:/repo/src/a.rs
DA:2,1
DA:3,0
DA:4,5
DA:12,0
DA:30,0
BRDA:2,0,0,1
BRDA:2,0,1,-
BRDA:4,0,0,0
BRDA:4,0,1,3
end_of_record
SF:/repo/src/other.rs
DA:1,0
end_of_record
"""


class ParseDiff(unittest.TestCase):
    def test_added_lines_per_file(self):
        added = dc.parse_diff(DIFF)
        self.assertEqual(added["src/a.rs"], {2, 3, 4, 12})
        self.assertEqual(added["src/new.rs"], {1})
        self.assertNotIn("src/gone.rs", added)


class ParseLcov(unittest.TestCase):
    def test_lines_and_branches(self):
        cov = dc.parse_lcov(LCOV, "/repo")
        a = cov["src/a.rs"]
        self.assertEqual(a.lines[3], 0)
        self.assertEqual(a.branches[2], [True, False])
        self.assertEqual(a.branches[4], [False, True])
        self.assertIn("src/other.rs", cov)

    def test_repeated_line_keeps_the_highest_count(self):
        cov = dc.parse_lcov("SF:/r/x.rs\nDA:1,0\nDA:1,2\nend_of_record\n", "/r")
        self.assertEqual(cov["x.rs"].lines[1], 2)

    def test_records_outside_a_file_are_ignored(self):
        self.assertEqual(dc.parse_lcov("DA:1,1\nBRDA:1,0,0,1\n", "/r"), {})


class Measure(unittest.TestCase):
    def setUp(self):
        self.res = dc.measure(dc.parse_diff(DIFF), dc.parse_lcov(LCOV, "/repo"))

    def test_counts_only_added_instrumented_lines(self):
        self.assertEqual((self.res.lines_hit, self.res.lines_total), (2, 4))
        self.assertEqual((self.res.branches_hit, self.res.branches_total), (2, 4))
        self.assertEqual(self.res.missed_lines, {"src/a.rs": [3, 12]})
        self.assertEqual(self.res.missed_branches, {"src/a.rs": [2, 4]})

    def test_report_fails_below_threshold(self):
        ok, text = dc.report(self.res, 95)
        self.assertFalse(ok)
        self.assertIn("| Lines | 2 | 4 | 50.0% |", text)
        self.assertIn("`src/a.rs`: 3, 12", text)

    def test_report_passes_at_threshold(self):
        ok, _ = dc.report(self.res, 50)
        self.assertTrue(ok)

    def test_nothing_to_cover_passes(self):
        ok, text = dc.report(dc.Result(), 95)
        self.assertTrue(ok)
        self.assertIn("100.0%", text)


if __name__ == "__main__":
    unittest.main()
