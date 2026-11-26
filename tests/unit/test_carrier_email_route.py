"""Inbound carrier email routing (gui/modules/carrier_email/functions.py)."""
import importlib.util
import os
import sys
import unittest

from _helpers import GUI, stub_module


def load(authserv_id='', sinch_account='555000'):
    stub_module('settings', SINCH_SFTP_ACCOUNT=sinch_account,
                CARRIER_IMAP_AUTHSERV_ID=authserv_id)
    stub_module('shared', IO=type('IO', (), {
        'printwarn': staticmethod(lambda m: None),
        'printinfo': staticmethod(lambda m: None),
        'printerr': staticmethod(lambda m: None)}),
        debugException=lambda e: None)
    path = os.path.join(GUI, 'modules', 'carrier_email', 'functions.py')
    spec = importlib.util.spec_from_file_location('ce_functions', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SUBJ = 'New Voice Rates from IDT Express'
PASS = ('mx.example.net; spf=pass smtp.mailfrom=idt.net; '
        'dkim=pass header.d=idt.net; dmarc=pass header.from=idt.net')


def msg(mod, frm, subj, auth=()):
    head = ''.join(f'Authentication-Results: {a}\n' for a in auth)
    raw = f'{head}From: {frm}\nTo: rates@example.net\nSubject: {subj}\n\nbody\n'
    return mod._parse_message(raw.encode())


class IdtRateDeck(unittest.TestCase):

    def setUp(self):
        self.m = load()

    def route(self, *a, **k):
        return self.m._route(msg(self.m, *a, **k))

    def test_genuine(self):
        self.assertEqual(self.route('IDT Express <idtexpress@idt.net>', SUBJ, [PASS]), 'idt_ratedeck')

    def test_dmarc_only(self):
        self.assertEqual(self.route('idtexpress@idt.net', SUBJ,
                                    ['mx.example.net; dmarc=pass header.from=idt.net']), 'idt_ratedeck')

    def test_rejections_forward_instead(self):
        cases = {
            'display-name spoof': ('idtexpress@idt.net <evil@attacker.example>', [PASS]),
            'other sender': ('evil@attacker.example', [PASS]),
            'no auth results': ('idtexpress@idt.net', []),
            'forged pass below a fail': ('idtexpress@idt.net', [
                'mx.example.net; dkim=fail header.d=idt.net; dmarc=fail header.from=idt.net', PASS]),
            'lookalike domain': ('idtexpress@idt.net', [
                'mx.example.net; dkim=pass header.d=notidt.net.evil.example']),
        }
        for name, (frm, auth) in cases.items():
            with self.subTest(name):
                self.assertIsNone(self.route(frm, SUBJ, auth))

    def test_authserv_id_pin(self):
        m = load(authserv_id='mx.example.net')
        self.assertEqual(m._route(msg(m, 'idtexpress@idt.net', SUBJ, [PASS])), 'idt_ratedeck')
        other = PASS.replace('mx.example.net', 'mx.evil.example')
        self.assertIsNone(m._route(msg(m, 'idtexpress@idt.net', SUBJ, [other])))


class Sinch(unittest.TestCase):

    def test_account_from_settings(self):
        m = load(sinch_account='555000')
        self.assertEqual(m._route(msg(m, 'x@sinch.example', 'Inteliquent LD_DAILY Files to: 555000')), 'sinch')
        self.assertIsNone(m._route(msg(m, 'x@sinch.example', 'Inteliquent LD_DAILY Files to: 999999')))

    def test_any_account_when_unset(self):
        m = load(sinch_account='')
        self.assertEqual(m._route(msg(m, 'x@sinch.example', 'Inteliquent CDR_INT Files to: 123456')), 'sinch')


if __name__ == '__main__':
    unittest.main()
