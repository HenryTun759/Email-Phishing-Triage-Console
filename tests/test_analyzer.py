import hashlib
from pathlib import Path
import unittest
from triage.analyzer import analyze, MAX_BYTES, defang

SAMPLES = Path(__file__).resolve().parents[1] / 'samples'


class AnalyzerTests(unittest.TestCase):
    def test_credential_case(self):
        result = analyze((SAMPLES / 'credential-phishing.eml').read_bytes())
        self.assertEqual(result['risk'], 'High')
        self.assertEqual(result['score'], 100)
        self.assertIn('LINK_MISMATCH', {f['rule'] for f in result['findings']})
        self.assertEqual(len(result['urls']), 2)

    def test_routine_not_certified_safe(self):
        result = analyze((SAMPLES / 'routine-update.eml').read_bytes())
        self.assertEqual(result['score'], 0)
        self.assertEqual(result['risk'], 'Low')
        self.assertIn('Low risk does not mean safe', ' '.join(result['limitations']))

    def test_attachment_bytes_hash_and_rules(self):
        result = analyze((SAMPLES / 'invoice-attachment.eml').read_bytes())
        expected = b'Synthetic training attachment. No executable code.\n'
        self.assertEqual(result['attachments'][0]['sha256'], hashlib.sha256(expected).hexdigest())
        self.assertEqual(result['score'], 55)
        self.assertEqual(result['attachments'][0]['bytes'], len(expected))

    def test_case_identity_uses_original_bytes(self):
        raw = b'From: a@example.org\r\nSubject: Test\r\n\r\nHello\r\n'
        self.assertEqual(analyze(raw)['email_sha256'], hashlib.sha256(raw).hexdigest())
        self.assertEqual(analyze(raw)['case_id'], analyze(raw)['case_id'])

    def test_input_rejected(self):
        for raw in (b'', b'not an email', b'x' * (MAX_BYTES + 1)):
            with self.subTest(raw_size=len(raw)), self.assertRaises(ValueError):
                analyze(raw)

    def test_html_is_extracted_not_rendered(self):
        raw = b'Subject: HTML\nContent-Type: text/html\n\n<script>alert(1)</script><p>Hello</p><img src="https://tracker.example/pixel">'
        result = analyze(raw)
        self.assertNotIn('alert', result['body_preview'])
        self.assertIn('Hello', result['body_preview'])
        self.assertEqual(result['urls'], [])

    def test_unknown_charset_fallback(self):
        self.assertIn('hello', analyze(b'Subject: Test\nContent-Type: text/plain; charset=no-such-charset\n\nhello')['body_preview'])

    def test_base64_body(self):
        result = analyze(b'Subject: Test\nContent-Transfer-Encoding: base64\n\naGVsbG8=')
        self.assertEqual(result['body_preview'], 'hello')

    def test_ip_and_userinfo(self):
        result = analyze(b'Subject: Test\n\nhttps://trusted.example@192.0.2.1/login')
        rules = {f['rule'] for f in result['findings']}
        self.assertTrue({'IP_URL', 'URL_USERINFO'}.issubset(rules))

    def test_repeated_rule_does_not_inflate_score(self):
        result = analyze(b'Subject: Test\n\nhttp://192.0.2.1/a http://192.0.2.2/b')
        self.assertEqual(result['score'], 15)

    def test_multiple_auth_headers_retained(self):
        result = analyze(b'Subject: Test\nAuthentication-Results: one; SPF=PASS\nAuthentication-Results: two; spf=fail\n\nhello')
        self.assertIn('fail', result['authentication']['spf'])
        self.assertEqual(len(result['authentication_headers']), 2)
        self.assertEqual(result['score'], 10)

    def test_defanging(self):
        self.assertEqual(defang('https://example.org'), 'hxxps://example[.]org')

    @staticmethod
    def html(body):
        return analyze(b'From: a@example.org\nSubject: Test\nContent-Type: text/html; charset=utf-8\n\n' + body.encode())

    @staticmethod
    def rules(result):
        return {finding['rule'] for finding in result['findings']}

    def test_link_without_destination_does_not_crash(self):
        self.assertIn('Click', self.html('<a href>Click</a>')['body_preview'])

    def test_unusable_charset_labels_do_not_crash(self):
        for label in ('idna', 'undefined', '"utf\0-8"'):
            with self.subTest(label=label):
                raw = f'Subject: Test\nContent-Type: text/plain; charset={label}\n\nhello'.encode()
                self.assertIn('hello', analyze(raw)['body_preview'])

    def test_unclosed_and_nested_links_are_extracted(self):
        for body in ('<a href="https://evil.example/x">https://good.example',
                     '<a href="https://evil.example/x">https://good.example<a href="https://b.example">b</a>'):
            with self.subTest(body=body):
                result = self.html(body)
                self.assertIn('LINK_MISMATCH', self.rules(result))
                self.assertIn('hxxps://evil[.]example/x', [url['value'] for url in result['urls']])

    def test_whitespace_around_link_destination(self):
        self.assertEqual(self.html('<a href=" https://evil.example/x\n">x</a>')['urls'][0]['host'], 'evil[.]example')

    def test_inline_tags_do_not_split_keywords(self):
        result = self.html('<p>ur<b>gent</b></p><p>ver<i>ify your account</i> https://a.example</p>')
        self.assertTrue({'URGENCY', 'CREDENTIALS'}.issubset(self.rules(result)))

    def test_block_tags_separate_words(self):
        self.assertRegex(self.html('<p>one</p><p>two</p>three<br>four')['body_preview'], r'one\s+two\s+three\s+four')

    def test_trailing_html_text_is_kept(self):
        self.assertEqual(self.html('<p>x</p>https://a.example/?a=1&b=2')['urls'][0]['value'], 'hxxps://a[.]example/?a=1&b=2')

    def test_every_url_in_preview_is_defanged(self):
        preview = analyze(b'Subject: Test\n\nfirst http://localhost/a then https://localhost/b')['body_preview']
        self.assertNotRegex(preview, r'https?://')
        self.assertEqual(defang('httpbin.example'), 'httpbin[.]example')

    def test_internationalized_lookalike_host_is_flagged(self):
        result = analyze('Subject: Test\n\nhttps://\u0430pple.example/'.encode())
        self.assertIn('PUNYCODE', self.rules(result))
        self.assertTrue(result['urls'][0]['host'].startswith('xn--'))

    def test_url_punctuation(self):
        text = '[https://a.example/x] (https://b.example/a_(b)) https://c.example/y! http://[::1]'
        result = analyze(f'Subject: Test\n\n{text}'.encode())
        self.assertEqual({url['value'] for url in result['urls']}, {
            'hxxps://a[.]example/x', 'hxxps://b[.]example/a_(b)', 'hxxps://c[.]example/y', 'hxxp://[::1]'})

    def test_byte_order_mark_and_leading_blank_lines(self):
        for prefix in (b'\xef\xbb\xbf', b'\r\n\r\n'):
            with self.subTest(prefix=prefix):
                raw = prefix + b'From: a@example.org\r\nSubject: Test\r\n\r\nHello'
                result = analyze(raw)
                self.assertEqual(result['subject'], 'Test')
                self.assertEqual(result['email_sha256'], hashlib.sha256(raw).hexdigest())

    def test_all_reply_to_addresses_are_checked(self):
        result = analyze(b'From: a@example.org\nReply-To: a@example.org, b@evil.example\nSubject: Test\n\nx')
        self.assertIn('REPLY_TO', self.rules(result))

    def test_vendor_header_names_are_not_authentication_results(self):
        result = analyze(b'Subject: Test\nAuthentication-Results: mx; x-dkim=fail; dkim=pass\n\nx')
        self.assertEqual(result['authentication']['dkim'], ['pass'])
        self.assertEqual(result['score'], 0)

    def test_double_extension_variants(self):
        for name in ('slides.pptx.exe', 'photo.jpeg.exe'):
            with self.subTest(name=name):
                raw = f'Subject: Test\nContent-Disposition: attachment; filename="{name}"\n\nx'.encode()
                self.assertTrue({'DOUBLE_EXTENSION', 'ATTACHMENT_RISK'}.issubset(self.rules(analyze(raw))))


    def test_bare_domain_link_text(self):
        link = '<a href="https://evil.example/x">{}</a>'
        for label in ('www.bank.example', 'bank.com', 'bank.com/login'):
            with self.subTest(label=label):
                self.assertIn('LINK_MISMATCH', self.rules(self.html(link.format(label))))
        for label in ('report.pdf', 'Read more', 'www.evil.example', 'www.mail.evil.example'):
            with self.subTest(label=label):
                self.assertNotIn('LINK_MISMATCH', self.rules(self.html(link.format(label))))

    def test_more_active_attachment_types(self):
        for name in ('a.jar', 'a.msi', 'a.pptm', 'a.html', 'a.svg'):
            with self.subTest(name=name):
                raw = f'Subject: Test\nContent-Disposition: attachment; filename="{name}"\n\nx'.encode()
                self.assertIn('ATTACHMENT_RISK', self.rules(analyze(raw)))


if __name__ == '__main__':
    unittest.main()
