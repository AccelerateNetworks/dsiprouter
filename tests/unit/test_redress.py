"""Public redress form for blocked callers (gui/modules/redress/routes.py):
input validation, header-safe cleaning, bot filters and the support email."""
import os
import re
import time
import unittest

import jinja2

from _helpers import GUI, load_functions

R = load_functions(os.path.join(GUI, 'modules', 'redress', 'routes.py'),
                   ['EMAIL_RE', 'REF_RE', 'MIN_FILL_SECONDS', 'normalize_nanp', 'clean_line', 'clean_text',
                    'validate', 'is_bot', 'compose'],
                   inject={'re': re, 'time': time})

GOOD = {'phone_number': '(206) 555-0142', 'email': 'pat@example.org', 'message': 'We call our clients about appointments.',
        'name': 'Pat', 'ref_id': '0123456789abcdef'}


class Validation(unittest.TestCase):
    def test_good_request(self):
        f, errors = R.validate(GOOD)
        self.assertEqual(errors, [])
        self.assertEqual(f['phone_number'], '12065550142')
        self.assertEqual(f['ref_id'], '0123456789abcdef')

    def test_rejects_bad_number_email_and_short_message(self):
        _, errors = R.validate({'phone_number': '12345', 'email': 'nope', 'message': 'hi'})
        self.assertEqual(len(errors), 3)
        self.assertIsNone(R.normalize_nanp('+1 055 555 0142'))

    def test_header_injection_is_neutralised(self):
        f, errors = R.validate(dict(GOOD, email='pat@example.org\r\nBcc: x@evil.test', name='A\r\nB'))
        self.assertTrue(errors)            # email with CR/LF fails validation outright
        self.assertNotIn('\n', R.clean_line('A\r\nB', 50))
        f, _ = R.validate(dict(GOOD, name='A\r\nB'))
        self.assertEqual(f['name'], 'A B')

    def test_unknown_reference_id_is_dropped(self):
        f, _ = R.validate(dict(GOOD, ref_id="'; drop"))
        self.assertEqual(f['ref_id'], '')


class Bots(unittest.TestCase):
    def test_honeypot_and_speed(self):
        now = 1000.0
        self.assertTrue(R.is_bot({'website': 'x', 'ts': '900'}, now))
        self.assertTrue(R.is_bot({'ts': '999'}, now))
        self.assertTrue(R.is_bot({'ts': 'abc'}, now))
        self.assertFalse(R.is_bot({'ts': '990'}, now))


class Email(unittest.TestCase):
    def test_compose_has_the_details_and_the_log_hint(self):
        f, _ = R.validate(GOOD)
        subject, body = R.compose(7, f, '198.51.100.9')
        self.assertIn('#7', subject)
        self.assertIn('+12065550142', subject)
        self.assertIn("blk_id=0123456789abcdef", body)
        self.assertIn('198.51.100.9', body)


class Template(unittest.TestCase):
    def render(self, **kw):
        env = jinja2.Environment(loader=jinja2.FileSystemLoader(os.path.join(GUI, 'templates')), autoescape=True)
        base = dict(values={}, errors=[], done=False, ts=0, ref_id='', company='Example Telecom',
                    csrf_token=lambda: 'tok')
        base.update(kw)
        return env.get_template('redress.html').render(**base)

    def test_form_escapes_user_values_and_carries_csrf(self):
        html = self.render(values={'message': '<script>x</script>'}, errors=['bad'])
        self.assertIn('&lt;script&gt;', html)
        self.assertIn('name="csrf_token" value="tok"', html)
        self.assertIn('name="website"', html)
        self.assertIn('Example Telecom blocks calls', html)

    def test_done_page(self):
        self.assertIn('Request received', self.render(done=True))


if __name__ == '__main__':
    unittest.main()
