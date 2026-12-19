"""Command line interface for checking a saved NXT RDATA line."""

import argparse
import os
import re
import stat
import sys

NAMES = {
    1: 'A', 2: 'NS', 3: 'MD', 4: 'MF', 5: 'CNAME', 6: 'SOA',
    7: 'MB', 8: 'MG', 9: 'MR', 10: 'NULL', 11: 'WKS', 12: 'PTR',
    13: 'HINFO', 14: 'MINFO', 15: 'MX', 16: 'TXT', 17: 'RP',
    18: 'AFSDB', 19: 'X25', 20: 'ISDN', 21: 'RT', 22: 'NSAP',
    23: 'NSAP-PTR', 24: 'SIG', 25: 'KEY', 26: 'PX', 27: 'GPOS',
    28: 'AAAA', 29: 'LOC', 30: 'NXT', 31: 'EID', 32: 'NIMLOC',
    33: 'SRV', 34: 'ATMA', 35: 'NAPTR', 36: 'KX', 37: 'CERT',
    38: 'A6', 39: 'DNAME', 40: 'SINK', 41: 'OPT', 42: 'APL',
    43: 'DS', 44: 'SSHFP', 45: 'IPSECKEY', 46: 'RRSIG', 47: 'NSEC',
    48: 'DNSKEY', 49: 'DHCID', 50: 'NSEC3', 51: 'NSEC3PARAM',
    52: 'TLSA', 53: 'SMIMEA', 54: 'DELEGPARAM', 55: 'HIP',
    56: 'NINFO', 57: 'RKEY', 58: 'TALINK', 59: 'CDS', 60: 'CDNSKEY',
    61: 'OPENPGPKEY', 62: 'CSYNC', 63: 'ZONEMD', 64: 'SVCB', 65: 'HTTPS',
    66: 'DSYNC', 67: 'HHIT', 68: 'BRID', 69: 'UNECE', 70: 'ISO',
    99: 'SPF', 100: 'UINFO', 101: 'UID', 102: 'GID', 103: 'UNSPEC',
    104: 'NID', 105: 'L32', 106: 'L64', 107: 'LP', 108: 'EUI48', 109: 'EUI64',
}
TYPES = {name: number for number, name in NAMES.items()}


def valid_name(name: str) -> bool:
    if name == '.':
        return True
    labels = (name[:-1] if name.endswith('.') else name).split('.')
    if sum(len(label) + 1 for label in labels) + 1 > 255:
        return False
    for label in labels:
        if not 1 <= len(label) <= 63:
            return False
        if label == '*':
            continue
        if not re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?', label):
            return False
    return True


def digits(token: str) -> bool:
    return bool(token) and all('0' <= c <= '9' for c in token)


def parse(data: bytes) -> str:
    if data.endswith(b'\n'):
        data = data[:-1]
    if any(c in data for c in (b'\r', b'\n', b'\0', b'(', b')')):
        return 'error bad-line'
    try:
        line = data.decode('ascii')
    except UnicodeDecodeError:
        return 'error bad-line'
    tokens = re.findall(r'[^ \t]+', line.split(';', 1)[0])
    if not tokens:
        return 'error bad-line'
    name, words = tokens[0], tokens[1:]
    if not valid_name(name):
        return 'error bad-name'
    if not words:
        return 'error bad-bitmap'
    if any(digits(word) for word in words):
        if len(words) != 1:
            return 'error bad-bitmap'
        significant = words[0].lstrip('0')
        if len(significant) >= 40:
            return 'error type-above-127'
        value = int(significant or '0')
        width = (value.bit_length() + 7) // 8
        if width < 4:
            return 'error bitmap-ambiguous'
        if width > 16:
            return 'error type-above-127'
        bitmap = value.to_bytes(width, 'big')
        if bitmap[0] & 0x80:
            return 'error other-bitmap-format'
        if bitmap[-1] == 0:
            return 'error trailing-zero'
        if not bitmap[3] & 2:
            return 'error nxt-bit-off'
        selected = [n for n in range(width * 8) if bitmap[n // 8] & (1 << (7 - n % 8))]
    else:
        selected_set = set()
        for word in words:
            upper = word.upper()
            if upper not in TYPES:
                return 'error bad-type'
            selected_set.add(TYPES[upper])
        if 30 not in selected_set:
            return 'error nxt-missing'
        selected = sorted(selected_set)
    return 'nxt ' + name + ' ' + ' '.join(NAMES.get(n, str(n)) for n in selected)


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, 'usage: nxt-rr-check FILE\n')


def main() -> int:
    parser = ArgumentParser(prog='nxt-rr-check', allow_abbrev=False, description='Check one saved NXT line for the next name and the type bitmap.')
    parser.add_argument('--version', action='version', version='nxt-rr-check 0.1.0')
    parser.add_argument('path')
    args = sys.argv[1:]
    if any('\n' in arg or '\r' in arg for arg in args) or (args and (len(args) != 1 or args[0] == '-')):
        parser.error('expected one file path')
    path = parser.parse_args(args).path
    try:
        info = os.lstat(path)
        if stat.S_ISLNK(info.st_mode):
            print('symlink: ' + path)
            return 1
        if stat.S_ISDIR(info.st_mode):
            print('error directory')
            return 1
        with open(path, 'rb') as stream:
            data = stream.read(4097)
    except (OSError, ValueError):
        print('error unreadable')
        return 1
    result = 'error too-large' if len(data) > 4096 else parse(data)
    print(result)
    return int(result.startswith('error '))


if __name__ == '__main__':
    sys.exit(main())
