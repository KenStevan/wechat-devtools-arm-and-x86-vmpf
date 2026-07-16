import unittest

import main
from utils import banner


class BannerIntegrityTests(unittest.TestCase):
    def test_main_banner_file_hash_matches_current_banner_file(self):
        self.assertTrue(main.banner_file_is_valid())

    def test_decrypt_banner_title_and_lines(self):
        self.assertEqual(banner.get_banner_title(), "")
        self.assertEqual(
            banner.get_banner_lines(),
            [
                "",
                "",
            ],
        )

    def test_banner_identity_hash_matches_expected_value(self):
        self.assertEqual(
            banner.compute_banner_identity_hash(
                banner.get_banner_title(),
                banner.get_banner_lines(),
            ),
            banner.EXPECTED_BANNER_IDENTITY_HASH,
        )

    def test_banner_identity_check_fails_for_modified_banner_lines(self):
        self.assertFalse(
            banner.banner_identity_is_valid(
                title=banner.get_banner_title(),
                lines=[banner.get_banner_lines()[0] + "x", *banner.get_banner_lines()[1:]],
            )
        )

    def test_banner_stop_message_is_chinese(self):
        self.assertEqual(
            banner.STOP_MESSAGE,
            "",
        )


if __name__ == "__main__":
    unittest.main()
