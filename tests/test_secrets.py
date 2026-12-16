"""Rule T1: the secret detector (patterns, exclusions, allow.txt, masking)."""
import unittest

from _loader import LimCase
from samples import (DUMMY, DUMMY_VALUE, EXTRA_SAMPLES, HIGH_SAMPLES, MEDIUM_SAMPLES, PGP_PRIVATE_KEY, PLAIN_TEXTS, TILDE, medium, rep)

SHA256 = "5994471abb01112afcc18159f6cc74b4f511b99806da59b3caf5a9c173cacfc5"
MD5 = "d41d8cd98f00b204e9800998ecf8427e"


class HighConfidence(LimCase):
    def test_fixture_shapes(self):
        self.assertEqual(len(HIGH_SAMPLES["telegram-bot-token"].split(":")[1]), 35)
        self.assertEqual(len(HIGH_SAMPLES["google-api-key"]), 39)
        self.assertEqual(len(HIGH_SAMPLES["zai-key"]), 32 + 1 + 16)

    def test_every_sample_is_caught_with_its_type(self):
        for expected_type, sample in HIGH_SAMPLES.items():
            with self.subTest(type=expected_type):
                findings = self.secrets.find_secrets(f"before {sample} after")
                self.assertEqual([(f.type, f.confidence) for f in findings], [(expected_type, "high")])

    def test_sample_at_text_start_and_end(self):
        sample = HIGH_SAMPLES["api-key"]
        self.assertEqual(len(self.secrets.find_secrets(sample)), 1)
        self.assertEqual(len(self.secrets.find_secrets(sample + "\n")), 1)

    def test_unterminated_private_key_block_is_still_caught(self):
        text = "key:\n" + "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----\n" + "b3BlbnNzaC1rZXktdjE"
        findings = self.secrets.find_secrets(text)
        self.assertEqual([f.type for f in findings], ["private-key"])
        self.assertEqual(findings[0].end, len(text))

    def test_prefix_inside_a_word_is_not_a_key(self):
        self.assertEqual(self.secrets.find_secrets("task-1234567890abcdefghijKLMNOPQRSTuv and desk-proj-1234567890abcdefghij"), [])
        self.assertEqual(self.secrets.find_secrets("AKIAABCDEFGHIJKLMNOPQ"), [])  # 17 chars: not the AWS shape
        for sample in (HIGH_SAMPLES["xai-key"], HIGH_SAMPLES["groq-key"], HIGH_SAMPLES["hf-token"], HIGH_SAMPLES["zai-key"]):
            with self.subTest(sample=sample[:4]):
                self.assertEqual(self.secrets.find_secrets("my" + sample), [])

    def test_mask_removes_every_trace_of_the_value(self):
        for expected_type, sample in HIGH_SAMPLES.items():
            with self.subTest(type=expected_type):
                text = f"Here is the key:\n{sample}\nand do not lose it again."
                masked, findings = self.secrets.mask_secrets(text)
                self.assertEqual([f.type for f in findings], [expected_type])
                self.assertIn(f"[SECRET {expected_type} masked]", masked)
                self.assertNotIn(sample, masked)
                for piece in {sample[i:i + 8] for i in range(0, len(sample) - 7, 3)}:
                    self.assertNotIn(piece, masked)
                self.assertEqual(self.secrets.find_secrets(masked), [])
                self.assertTrue(masked.startswith("Here is the key:\n[SECRET ") and masked.endswith("\nand do not lose it again."))

    def test_positions_and_lines_refer_to_the_original_text(self):
        sample = HIGH_SAMPLES["telegram-bot-token"]
        text = "line one\nline two\n" + sample + " tail"
        masked, findings = self.secrets.mask_secrets(text)
        finding = findings[0]
        self.assertEqual((finding.start, finding.end, finding.line), (len("line one\nline two\n"), len("line one\nline two\n") + len(sample), 3))
        self.assertEqual(text[finding.start:finding.end], sample)
        self.assertEqual(masked.count("\n"), text.count("\n"))


class NewPatterns(LimCase):
    def test_pgp_private_key_block_is_a_private_key(self):
        text = "key:\n" + PGP_PRIVATE_KEY + "\nend"
        findings = self.secrets.find_secrets(text)
        self.assertEqual([(f.type, f.confidence) for f in findings], [("private-key", "high")])
        masked, _ = self.secrets.mask_secrets(text)
        self.assertNotIn("PRIVATE KEY BLOCK", masked)
        self.assertEqual(self.secrets.find_secrets("-----BEGIN " + "PGP " + "PUBLIC KEY BLOCK-----\n" + rep("A1b2C3d4E5", 60)), [])

    def test_other_prefixes_of_the_families_are_caught_with_their_type(self):
        for expected_type, samples in EXTRA_SAMPLES.items():
            for sample in samples:
                with self.subTest(type=expected_type, prefix=sample[:5]):
                    masked, findings = self.secrets.mask_secrets(f"Here: {sample}\ntake it.")
                    self.assertEqual([(f.type, f.confidence) for f in findings], [(expected_type, "high")])
                    self.assertNotIn(sample, masked)
                    self.assertNotIn(sample[6:18], masked)

    def test_zai_key_needs_the_full_shape(self):
        good = HIGH_SAMPLES["zai-key"]
        self.assertEqual([f.type for f in self.secrets.find_secrets("key: " + good)], ["zai-key"])
        for bad in (rep("0123456789abcdef", 31) + "." + rep("AbCdEf012345", 16),
                    rep("0123456789abcdef", 32) + "." + rep("AbCdEf012345", 15),
                    rep("0123456789abcdef", 32) + ".." + rep("AbCdEf012345", 16),
                    good.upper(), good + "x"):
            with self.subTest(bad=bad[:40]):
                self.assertEqual(self.secrets.find_secrets("key: " + bad), [])

    def test_bearer_token_in_a_header_line_but_not_in_prose(self):
        self.assertEqual([f.type for f in self.secrets.find_secrets("Authorization: " + HIGH_SAMPLES["bearer-token"])], ["bearer-token"])
        self.assertEqual([f.type for f in self.secrets.find_secrets("authorization: bearer " + rep("AbC-dEf_0123", 24) + "==")], ["bearer-token"])
        for prose in ("Bearer tokens are sent in the Authorization header.", "The bearer of this letter may collect the parcel.",
                      "Use Bearer authentication with a long-lived token value.", "Authorization: Bearer <token>",
                      "Authorization: Bearer " + rep("AbC-dEf_0123", 19)):
            with self.subTest(prose=prose):
                self.assertEqual(self.secrets.find_secrets(prose), [])

    def test_bearer_token_does_not_swallow_the_sentence_dot(self):
        text = "Header: " + HIGH_SAMPLES["bearer-token"] + ". More text follows."
        masked, findings = self.secrets.mask_secrets(text)
        self.assertEqual([f.type for f in findings], ["bearer-token"])
        self.assertEqual(masked, "Header: [SECRET bearer-token masked]. More text follows.")

    def test_xai_groq_hf_prefixes_need_twenty_characters(self):
        for type_name, sample in (("xai-key", HIGH_SAMPLES["xai-key"]), ("groq-key", HIGH_SAMPLES["groq-key"]), ("hf-token", HIGH_SAMPLES["hf-token"])):
            with self.subTest(type=type_name):
                self.assertEqual([f.type for f in self.secrets.find_secrets("key=" + sample)], [type_name])
                self.assertEqual(self.secrets.find_secrets("key=" + sample[:-1]), [])
        for text in ("xai-grok-3-release-notes-and-model-card", "hf_hub_download(model_id)", "gsk_", "hf_"):
            with self.subTest(text=text):
                self.assertEqual(self.secrets.find_secrets(text), [])

    def test_hashes_paths_and_identifiers_are_not_secrets(self):
        for text in (SHA256, SHA256[:32], MD5, "sha256: " + SHA256, "checksum " + MD5 + ".txt ok",
                     TILDE + "Library/Caches/" + rep("0123456789abcdef", 32) + "/" + rep("AbCdEf012345", 16),
                     "/tmp/" + rep("0123456789abcdef", 32) + "_" + rep("AbCdEf012345", 16) + ".data",
                     "550e8400-e29b-41d4-a716-446655440000", "Bearer auth docs at https://example.com/a/b/c/d/e/f/g/h/i/j/k"):
            with self.subTest(text=text[:48]):
                self.assertEqual(self.secrets.find_secrets(text), [])

    def test_jwt_counts_after_an_underscore(self):
        token = HIGH_SAMPLES["jwt"]
        for text in ("key_" + token, "t=" + token, "(" + token + ")"):
            with self.subTest(text=text[:8]):
                self.assertEqual([f.type for f in self.secrets.find_secrets(text)], ["jwt"])
        self.assertEqual(self.secrets.find_secrets("x" + token), [])  # not inside a longer base64url word


class MediumConfidence(LimCase):
    def test_assignments_are_caught_as_medium(self):
        for entry, value in MEDIUM_SAMPLES:
            text = medium(entry)
            with self.subTest(text=text):
                findings = [f for f in self.secrets.find_secrets(text) if f.confidence == "medium"]
                self.assertEqual(len(findings), 1)
                self.assertEqual(text[findings[0].start:findings[0].end], value)

    def test_new_keys_mask_the_value_in_the_reply_shape(self):
        for entry, value in MEDIUM_SAMPLES[6:]:  # pwd / passphrase / private_key / auth / AccountKey / pass
            with self.subTest(text=medium(entry)):
                masked, findings = self.secrets.mask_secrets("Note: " + medium(entry) + " end")
                self.assertEqual([f.confidence for f in findings], ["medium"])
                self.assertNotIn(value, masked)
                self.assertIn("[SECRET credential masked]", masked)

    def test_weak_key_auth_needs_a_credential_shaped_value(self):
        for text, expected in (("auth: " + rep("AbCdEf012345", 15), 1), ("auth=" + "Abcdefghij123", 1),
                               ("auth: " + rep("AbCdEf012345", 11), 0), ("auth: " + rep("1234567890", 2), 0),
                               ("auth: authentication is required", 0), ("author: BearerAbC1234567890", 0)):
            with self.subTest(text=text):
                self.assertEqual(len(self.secrets.find_secrets(text)), expected, text)

    def test_account_key_may_carry_slashes_but_is_never_a_path(self):
        self.assertEqual(len(self.secrets.find_secrets("AccountKey=" + rep("A1b2C3d4E5/+", 60) + "==")), 1)
        for text in ("AccountKey=/etc/keys", "AccountKey=" + TILDE + ".azure/key", "DATABASE_URL=postgres://app@db.example.com/x"):
            with self.subTest(text=text):
                self.assertEqual(self.secrets.find_secrets(text), [])

    def test_key_may_follow_an_underscore_but_not_continue_a_word(self):
        self.assertEqual(len(self.secrets.find_secrets("MY_TELEGRAM_BOT_TOKEN=" + rep("AbCdEf012345", 20))), 1)
        self.assertEqual(len(self.secrets.find_secrets("OPENAI_API_KEY=" + rep("AbCdEf012345", 20))), 1)
        self.assertEqual(self.secrets.find_secrets("xapi_key=" + rep("AbCdEf012345", 20)), [])

    def test_plain_text_next_to_the_new_families_passes(self):
        for text in PLAIN_TEXTS:
            with self.subTest(text=text):
                self.assertEqual(self.secrets.find_secrets(text), [])

    def test_prefixes_need_their_full_shape(self):
        for short in ("gho_" + rep("A1b2C3d4E5", 19), "glpat-" + rep("A1b2C3d4E5", 19), "sk_live_" + rep("A1b2C3d4E5", 15),
                      rep("A1b2C3d4E5", 23) + "." + rep("a1b2c3", 6) + "." + rep("A1b2C3d4E5", 27),
                      rep("A1b2C3d4E5", 24) + "." + rep("a1b2c3", 5) + "." + rep("A1b2C3d4E5", 27),
                      rep("A1b2C3d4E5", 24) + "." + rep("a1b2c3", 6) + "." + rep("A1b2C3d4E5", 26),
                      "pypi-" + rep("A1b2C3d4E5", 39), "SK" + rep("0123456789abcdeg", 32), "SK" + rep("0123456789abcdef", 31),
                      "GOCSPX-" + rep("A1b2C3d4E5", 19), "npm_" + rep("A1b2C3d4E5", 29),
                      "SG." + rep("A1b2C3d4E5", 22) + "." + rep("A1b2C3d4E5", 42),
                      "shpat_" + rep("A1b2C3d4E5", 23), "postgresql://app:" + rep("S3c", 3) + "@db.example.com",
                      "v." + HIGH_SAMPLES["discord-token"], HIGH_SAMPLES["sendgrid-key"] + ".tail"):
            with self.subTest(short=short[:12]):
                self.assertEqual(self.secrets.find_secrets("key: " + short), [])

    def test_hex_digests_are_not_secrets(self):
        for text in ("secret" + ": " + SHA256, "token" + ": " + MD5, "sha256 = " + SHA256):
            with self.subTest(text=text):
                self.assertEqual(self.secrets.find_secrets(text), [])

    def test_paths_references_and_code_are_not_secrets(self):
        for text in ("token=/home/alex/.config/app/token.txt", "password: ~" + "/secrets/pw.txt",
                     "secret: C:\\\\Users\\\\alex\\\\secret.txt", "api_key = ${OPENAI_API_KEY}",
                     "password: <your-password-here>", "api_key = os.environ[\"KEY\"]",
                     "token: getpass()"):
            with self.subTest(text=text):
                self.assertEqual(self.secrets.find_secrets(text), [])

    def test_bare_variable_names_and_short_values_are_not_secrets(self):
        for text in ("Set TELEGRAM_BOT_TOKEN in the environment", "password=", "password: short", "MY_PASSWORD",
                     "tokenizer" + "=" + "abcdefgh12345", "password_hint" + "=" + "abcdefgh12345", "**token:** short"):
            with self.subTest(text=text):
                self.assertEqual(self.secrets.find_secrets(text), [])

    def test_overlap_keeps_the_high_confidence_hit(self):
        findings = self.secrets.find_secrets("api_key=" + HIGH_SAMPLES["api-key"])
        self.assertEqual([(f.type, f.confidence) for f in findings], [("api-key", "high")])


class AllowList(LimCase):
    def test_literal_value_in_allow_txt(self):
        self.assertEqual(len(self.secrets.find_secrets(DUMMY)), 1)
        self.assertEqual(self.secrets.find_secrets(DUMMY, [DUMMY_VALUE]), [])

    def test_regular_expression_in_allow_txt(self):
        self.assertEqual(self.secrets.find_secrets(DUMMY, [r"dummy-token-\d+"]), [])

    def test_allow_applies_to_high_confidence_too(self):
        sample = HIGH_SAMPLES["api-key"]
        self.assertEqual(self.secrets.find_secrets("key " + sample, [sample]), [])
        self.assertEqual(len(self.secrets.find_secrets("key " + sample, ["something-else"])), 1)

    def test_allow_file_with_comments_and_blank_lines(self):
        (self.home / "allow.txt").write_text("# comment\n\n  " + DUMMY_VALUE + "  \n", encoding="utf-8")
        allow = self.core.read_lines(self.core.allow_path())
        self.assertEqual(allow, [DUMMY_VALUE])
        self.assertEqual(self.secrets.find_secrets(DUMMY, allow), [])

    def test_masking_honours_allow_list(self):
        masked, findings = self.secrets.mask_secrets(DUMMY, [DUMMY_VALUE])
        self.assertEqual((masked, findings), (DUMMY, []))


if __name__ == "__main__":
    unittest.main()
