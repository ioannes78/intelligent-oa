import unittest

from revocation_scope import OnlineSession as Session, select_revocations, verify_unchanged_controls


class RevocationScopeTest(unittest.TestCase):
    old_a = Session('opaque::old-A', 'synthetic-target')
    old_b = Session('opaque::old-B', 'synthetic-target')
    old_expired = Session('opaque::old-expired', 'synthetic-target')
    replacement = Session('opaque::new', 'synthetic-target')
    independent = Session('opaque::other', 'synthetic-other')
    new_other = Session('opaque::new-other', 'synthetic-other')
    before = (old_a, old_b, old_expired, independent)
    latest = (old_a, old_b, replacement, independent, new_other)

    def test_selects_multiple_old_target_sessions_only(self):
        self.assertEqual(select_revocations('synthetic-target', self.before, self.latest), {self.old_a.sid, self.old_b.sid})
        self.assertEqual(verify_unchanged_controls('synthetic-target', self.before, self.latest,
                                                   (self.new_other, self.independent, self.replacement)),
                         {'revoked_old_sessions': 2, 'replacement_and_other_sessions_preserved': True})

    def test_missing_controls_and_replaced_independent_account_do_not_count(self):
        for rows in ((self.old_a, self.independent), (self.old_a, self.replacement, self.new_other)):
            with self.assertRaisesRegex(ValueError, 'expected live replacement and independent account controls'):
                select_revocations('synthetic-target', self.before, rows)

    def test_ambiguous_duplicates_and_owner_drift_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'invalid or ambiguous'):
            select_revocations('synthetic-target', self.before + (self.old_a,), self.latest)
        with self.assertRaisesRegex(ValueError, 'ownership changed'):
            select_revocations('synthetic-target', self.before,
                               (Session(self.old_a.sid, 'synthetic-other'), self.independent, self.replacement))

    def test_wrong_deletion_or_concurrent_inventory_change_does_not_pass(self):
        for rows in ((self.replacement, self.independent), (self.independent, self.new_other),
                     (self.old_a, self.replacement, self.independent, self.new_other),
                     (self.replacement, self.independent, self.new_other, Session('racing', 'synthetic-target'))):
            with self.assertRaisesRegex(ValueError, 'did not remove exactly'):
                verify_unchanged_controls('synthetic-target', self.before, self.latest, rows)

    def test_idempotent_retry_has_no_remaining_candidates_but_is_not_new_evidence(self):
        after = (self.replacement, self.independent, self.new_other)
        self.assertEqual(select_revocations('synthetic-target', self.before, after), set())
        with self.assertRaisesRegex(ValueError, 'did not remove exactly'):
            verify_unchanged_controls('synthetic-target', self.before, after, after)
