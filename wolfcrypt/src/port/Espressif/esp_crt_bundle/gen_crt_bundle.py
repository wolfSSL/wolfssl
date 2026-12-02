#!/usr/bin/env python
#
#  gen_crt_bundle.py
#
# Copyright (C) 2006-2026 wolfSSL Inc.
#
# This file is part of wolfSSL.
#
# wolfSSL is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 3 of the License, or
# (at your option) any later version.
#
# wolfSSL is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
#
# ESP32 x509 certificate bundle generation utility
#
# Converts PEM and DER certificates to a custom bundle format which stores just the
# subject name and public key to reduce space
#
# The bundle will have the format:
# number of certificates;
# crt 1 subject name length;
# crt 1 public key length;
# crt 1 subject name;
# crt 1 public key;
# crt 2...


from __future__ import with_statement

import argparse
import csv
import os
import re
import struct
import sys
import warnings
from io import open

# Some roots that Mozilla still trusts (e.g. Go Daddy Root Certificate
# Authority - G2) have serial number 0, which RFC 5280 disallows. cryptography
# warns when it parses them; it will keep accepting them while common trust
# stores need it: https://github.com/pyca/cryptography/issues/12948
# Ignore just that warning, so the build log stays clean and builds that turn
# warnings into errors (PYTHONWARNINGS=error) still work.
warnings.filterwarnings(
    'ignore',
    message="Parsed a serial number which wasn't positive")

try:
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import serialization

except ImportError:
    print('The cryptography package is not installed.'
          'Please refer to the Get Started section of the ESP-IDF Programming Guide for '
          'setting up the required packages.')
    raise

ca_bundle_bin_file = 'x509_crt_bundle_wolfssl'

quiet = False


def status(msg):
    """ Print status message to stderr """
    if not quiet:
        critical(msg)


def critical(msg):
    """ Print critical message to stderr """
    sys.stderr.write('gen_crt_bundle.py: ')
    sys.stderr.write(msg)
    sys.stderr.write('\n')


# The subject type string wolfSSL writes for each attribute OID (the table
# certNameSubject[] and the GetRDN() checks in wolfcrypt/src/asn.c). The
# runtime lookup compares these strings, so the bundle must be sorted on them.
RUNTIME_SUBJECT_TYPES = {
    '2.5.4.3': '/CN=',
    '2.5.4.4': '/SN=',
    '2.5.4.5': '/serialNumber=',
    '2.5.4.6': '/C=',
    '2.5.4.7': '/L=',
    '2.5.4.8': '/ST=',
    '2.5.4.9': '/street=',
    '2.5.4.10': '/O=',
    '2.5.4.11': '/OU=',
    '2.5.4.15': '/businessCategory=',
    '2.5.4.17': '/postalCode=',
    '2.5.4.18': '/userid=',
    '1.2.840.113549.1.9.1': '/emailAddress=',
    '0.9.2342.19200300.100.1.1': '/UID=',
    '0.9.2342.19200300.100.1.3': '/rfc822Mailbox=',
    '0.9.2342.19200300.100.1.5': '/favouriteDrink=',
    '0.9.2342.19200300.100.1.25': '/DC=',
    '1.3.6.1.4.1.311.60.2.1.2': '/jurisdictionST=',
    '1.3.6.1.4.1.311.60.2.1.3': '/jurisdictionC=',
}


# Attributes wolfSSL renders only in some builds (2.5.4.41-43, 2.5.4.46, with
# WOLFSSL_CERT_NAME_ALL; pkcs9 contentType, with WOLFSSL_CERT_REQ), or always
# renders but as a BIT STRING (2.5.4.45). The sort key can't match them, so
# such a root is refused.
RUNTIME_UNSUPPORTED_OIDS = {
    '2.5.4.41', '2.5.4.42', '2.5.4.43', '2.5.4.45', '2.5.4.46',
    '1.2.840.113549.1.9.3',
}

# Pilot attributes (RFC 4519) under this prefix. wolfSSL's GetRDN() has a type
# string for four of them (see RUNTIME_SUBJECT_TYPES) and fails on the rest
# below arc 128.
PILOT_PREFIX = '0.9.2342.19200300.100.1.'


def escape_runtime_value(value):
    """
    Escape a name value as wolfSSL's X509CertEscapeName() does: '/', '+' and
    '\\' get a backslash in front, and a NUL is written as \\x00.
    """
    out = []
    for ch in value:
        if ch == '\0':
            out.append('\\x00')
        elif ch in '/+\\':
            out.append('\\' + ch)
        else:
            out.append(ch)
    return ''.join(out)


class CertificateBundle:
    def __init__(self):
        self.certificates = []
        self.compressed_crts = []

        if os.path.isfile(ca_bundle_bin_file):
            os.remove(ca_bundle_bin_file)

    def add_from_path(self, crts_path):

        found = False
        for file_path in os.listdir(crts_path):
            found |= self.add_from_file(os.path.join(crts_path, file_path))

        if found is False:
            raise InputError('No valid x509 certificates found in %s' % crts_path)

    def add_from_file(self, file_path):
        try:
            if file_path.endswith('.pem'):
                status('Parsing certificates from %s' % file_path)
                with open(file_path, 'r', encoding='utf-8') as f:
                    crt_str = f.read()
                    # cacrt_local.pem may hold no certs; any other empty
                    # PEM input is a mistake and must fail the build.
                    self.add_from_pem(crt_str, allow_empty=(
                        os.path.basename(file_path) == 'cacrt_local.pem'))
                    return True

            elif file_path.endswith('.der'):
                status('Parsing certificates from %s' % file_path)
                with open(file_path, 'rb') as f:
                    crt_str = f.read()
                    self.add_from_der(crt_str)
                    return True

        except ValueError:
            critical('Invalid certificate in %s' % file_path)
            raise InputError('Invalid certificate')

        return False

    def add_from_pem(self, crt_str, allow_empty=False):
        """ A single PEM file may have multiple certificates """

        crt = ''
        count = 0
        start = False

        for strg in crt_str.splitlines(True):
            if strg == '-----BEGIN CERTIFICATE-----\n' and start is False:
                crt = ''
                start = True
            elif strg == '-----END CERTIFICATE-----\n' and start is True:
                crt += strg + '\n'
                start = False
                self.certificates.append(x509.load_pem_x509_certificate(crt.encode(), default_backend()))
                count += 1
            if start is True:
                crt += strg

        if count == 0:
            # An empty file is fine where allowed; one with a PEM marker
            # that was not read is not.
            if (not allow_empty) or ('-----BEGIN' in crt_str):
                raise InputError('No certificate found')
            status('No certificate found')
        else:
            status('Successfully added %d certificates' % count)

    def add_from_der(self, crt_str):
        self.certificates.append(x509.load_der_x509_certificate(crt_str, default_backend()))
        status('Successfully added 1 certificate')

    def runtime_subject_key(self, cert):
        """
        The subject string that esp_crt_bundle.c compares with strcmp(), as
        wolfSSL builds it (wolfcrypt/src/asn.c, GetRDN): "/<type>=<value>"
        for each attribute in certificate order, the value escaped as
        X509CertEscapeName() does. An attribute with no type string in
        wolfSSL is left out, as it is from the runtime string, except a
        pilot attribute that GetRDN() rejects, which fails the cert. Bytes
        are returned so the sort is byte-wise, like strcmp().
        """
        parts = []
        for attr in cert.subject:
            dotted = attr.oid.dotted_string
            if dotted in RUNTIME_UNSUPPORTED_OIDS:
                raise InputError(
                    'Subject %s has %s, which the bundle sort key does not '
                    'render as wolfSSL does; remove that root from the input'
                    % (cert.subject.rfc4514_string(), dotted))
            name_type = RUNTIME_SUBJECT_TYPES.get(dotted)
            if name_type is None:
                # GetRDN() fails the whole cert on a pilot attribute whose
                # last arc is below 128 and is not one it knows, so the root
                # could never be found. Refuse it rather than sort it.
                arc = dotted[len(PILOT_PREFIX):]
                if (dotted.startswith(PILOT_PREFIX) and arc.isdigit() and
                        int(arc) < 128):
                    raise InputError(
                        'Subject %s has %s, which wolfSSL does not parse; '
                        'remove that root from the input'
                        % (cert.subject.rfc4514_string(), dotted))
                continue
            value_type = getattr(attr, '_type', None)
            if value_type is None:
                # Fail closed: without the ASN.1 string type, a BMPString or
                # UniversalString value cannot be told apart from UTF8String.
                raise InputError(
                    'cryptography no longer exposes the ASN.1 string type of '
                    'name attributes; update gen_crt_bundle.py')
            if value_type.name in ('BMPString', 'UniversalString'):
                # wolfSSL copies these bytes undecoded; cryptography decodes.
                raise InputError(
                    'Subject %s has a %s value, which the bundle sort key '
                    'does not render as wolfSSL does; remove that root from '
                    'the input' % (cert.subject.rfc4514_string(),
                                   value_type.name))
            parts.append(name_type + escape_runtime_value(attr.value))
        key = ''.join(parts).encode('utf-8')
        # GetRDN() in wolfcrypt/src/asn.c drops an RDN once the name would
        # reach WC_ASN_NAME_MAX (330, or 360 with WOLFSSL_MULTI_ATTRIB). The
        # bound assumes the default macro and OPENSSL_EXTRA, which
        # esp_crt_bundle.c requires. Names of 329 bytes or fewer are kept
        # whole in both, so refuse longer ones.
        if len(key) > 329:
            raise InputError(
                'Subject %s is longer than wolfSSL keeps; remove that root '
                'from the input' % cert.subject.rfc4514_string())
        return key

    def sort_certificates_by_as_is(self, certificates):
        """
        Sort the list of certificates based on the DN string assembled in the specified order.
        """
        return sorted(certificates, key=self.sorting_key_as_is)

    def create_bundle(self):
        # Sort certificates in order to do binary search when looking up certificates
        # NOTE: When sorting, see `esp_crt_bundle.c`;
        #       Use `#define CERT_BUNDLE_UNSORTED` when not sorting.
        #
        # Render each subject once: the sort key is also the duplicate key.
        keyed = sorted(((self.runtime_subject_key(crt), crt)
                        for crt in self.certificates),
                       key=lambda kc: kc[0])

        # esp_crt_bundle.c finds a root by a binary search on its subject
        # name, so of two different certs with one subject only one is ever
        # found. Drop exact duplicates; fail on conflicting ones. Compare the
        # runtime subject string the bundle is sorted on, so subjects that
        # wolfSSL renders the same also collide.
        by_subject = {}
        unique = []
        for key, crt in keyed:
            der = crt.public_bytes(serialization.Encoding.DER)
            if key in by_subject:
                first, first_der = by_subject[key]
                if first_der != der:
                    critical('Two certificates with subject %s: %s and %s' %
                             (key.decode('utf-8', 'replace'),
                              first.subject.rfc4514_string(),
                              crt.subject.rfc4514_string()))
                    raise InputError('Duplicate certificate subject')
                status('Dropping a repeated certificate: %s' %
                       crt.subject.rfc4514_string())
                continue
            by_subject[key] = (crt, der)
            unique.append((crt, der))
        self.certificates = [crt for crt, _ in unique]

        bundle = struct.pack('>H', len(unique))

        for _, cert_der in unique:
            cert_der_len = len(cert_der)

            len_data = struct.pack('>H', cert_der_len)
            bundle += len_data
            bundle += cert_der

        return bundle

    def add_with_filter(self, crts_path, filter_path):

        filter_set = set()
        with open(filter_path, 'r', encoding='utf-8') as f:
            csv_reader = csv.reader(f, delimiter=',')

            # Skip header
            next(csv_reader)
            for row in csv_reader:
                if not row:
                    continue
                if len(row) < 2:
                    raise InputError('Malformed row in %s: %s' %
                                     (filter_path, row))
                filter_set.add(row[1])

        status('Parsing certificates from %s' % crts_path)
        crt_str = []
        with open(crts_path, 'r', encoding='utf-8') as f:
            crt_str = f.read()

            # Split all certs into a list of (name, certificate string) tuples
            pem_crts = re.findall(r'(^.+?)\n(=+\n[\s\S]+?END CERTIFICATE-----\n)', crt_str, re.MULTILINE)

            filtered_crts = ''
            matched = set()
            for name, crt in pem_crts:
                if name in filter_set:
                    filtered_crts += crt
                    matched.add(name)

        # An unmatched name would drop that CA from the bundle, so fail: the
        # filter file must be updated together with cacrt_all.pem.
        unmatched = sorted(filter_set - matched)
        for name in unmatched:
            critical('Filter name not found in %s: %s' % (crts_path, name))
        if unmatched:
            raise InputError('%d filter name(s) not found in %s' %
                             (len(unmatched), crts_path))

        self.add_from_pem(filtered_crts)


class InputError(RuntimeError):
    def __init__(self, e):
        super(InputError, self).__init__(e)


def main():
    global quiet

    parser = argparse.ArgumentParser(description='ESP-IDF x509 certificate bundle utility')

    parser.add_argument('--quiet', '-q', help="Don't print non-critical status messages to stderr", action='store_true')
    parser.add_argument('--input', '-i', nargs='+', required=True,
                        help='Paths to the custom certificate folders or files to parse, parses all .pem or .der files')
    parser.add_argument('--filter', '-f', help='Path to CSV-file where the second columns contains the name of the certificates \
                        that should be included from cacrt_all.pem')

    args = parser.parse_args()

    quiet = args.quiet

    bundle = CertificateBundle()

    for path in args.input:
        if os.path.isfile(path):
            if os.path.basename(path) == 'cacrt_all.pem' and args.filter:
                bundle.add_with_filter(path, args.filter)
            else:
                bundle.add_from_file(path)
        elif os.path.isdir(path):
            bundle.add_from_path(path)
        else:
            raise InputError('Invalid --input=%s, is neither file nor folder' % args.input)

    if len(bundle.certificates) == 0:
        raise InputError('No certificates found in any input')

    crt_bundle = bundle.create_bundle()

    # After create_bundle(), which drops repeated certificates.
    status('Successfully added %d certificates in total' % len(bundle.certificates))

    with open(ca_bundle_bin_file, 'wb') as f:
        f.write(crt_bundle)


if __name__ == '__main__':
    try:
        main()
    except InputError as e:
        print(e)
        sys.exit(2)
