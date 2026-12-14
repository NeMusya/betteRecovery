#!/usr/bin/env python3

"""
BetteRecovery.py — Multi-threaded macOS recovery image downloader.

Based on macrecovery.py from Acidanthera's OpenCorePkg:
Copyright (c) 2019, vit9696. All rights reserved.
Licensed under the BSD 3-Clause License.

Multi-threaded HTTP Range downloader patch added to bypass single-stream
CDN throttling while preserving AssetToken session authentication and
chunklist SHA-256 verification.
"""


import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import hashlib
import json
import linecache
import os
import random
import shutil
import struct
import string
import sys
import threading

try:
    from urllib.request import Request, HTTPError, urlopen
    from urllib.parse import urlparse
except ImportError:
    print('ERROR: Python 2 is not supported, please use Python 3')
    sys.exit(1)

SELF_DIR = os.path.dirname(os.path.realpath(__file__))

# MacPro7,1
RECENT_MAC = 'Mac-27AD2F918AE68F61'
MLB_ZERO = '00000000000000000'
MLB_VALID = 'F5K105303J9K3F71M'
MLB_PRODUCT = 'F5K00000000K3F700'

TYPE_SID = 16
TYPE_K = 64
TYPE_FG = 64

INFO_PRODUCT = 'AP'
INFO_IMAGE_LINK = 'AU'
INFO_IMAGE_HASH = 'AH'
INFO_IMAGE_SESS = 'AT'
INFO_SIGN_LINK = 'CU'
INFO_SIGN_HASH = 'CH'
INFO_SIGN_SESS = 'CT'
INFO_REQURED = [INFO_PRODUCT, INFO_IMAGE_LINK, INFO_IMAGE_HASH, INFO_IMAGE_SESS, INFO_SIGN_LINK, INFO_SIGN_HASH, INFO_SIGN_SESS]

TERMINAL_MARGIN = 2
NUM_THREADS = 16


def run_query(url, headers, post=None, raw=False):
    if post is not None:
        data = '\n'.join(entry + '=' + post[entry] for entry in post).encode()
    else:
        data = None
    req = Request(url=url, headers=headers, data=data)
    try:
        response = urlopen(req)
        if raw:
            return response
        return dict(response.info()), response.read()
    except HTTPError as e:
        print(f'ERROR: "{e}" when connecting to {url}')
        sys.exit(1)


def generate_id(id_type, id_value=None):
    return id_value or ''.join(random.choices(string.hexdigits[:16].upper(), k=id_type))


def product_mlb(mlb):
    return '00000000000' + mlb[11:15] + '00'


def mlb_from_eeee(eeee):
    if len(eeee) != 4:
        print('ERROR: Invalid EEEE code length!')
        sys.exit(1)

    return f'00000000000{eeee}00'


Apple_EFI_ROM_public_key_1 = 0xC3E748CAD9CD384329E10E25A91E43E1A762FF529ADE578C935BDDF9B13F2179D4855E6FC89E9E29CA12517D17DFA1EDCE0BEBF0EA7B461FFE61D94E2BDF72C196F89ACD3536B644064014DAE25A15DB6BB0852ECBD120916318D1CCDEA3C84C92ED743FC176D0BACA920D3FCF3158AFF731F88CE0623182A8ED67E650515F75745909F07D415F55FC15A35654D118C55A462D37A3ACDA08612F3F3F6571761EFCCBCC299AEE99B3A4FD6212CCFFF5EF37A2C334E871191F7E1C31960E010A54E86FA3F62E6D6905E1CD57732410A3EB0C6B4DEFDABE9F59BF1618758C751CD56CEF851D1C0EAA1C558E37AC108DA9089863D20E2E7E4BF475EC66FE6B3EFDCF

ChunkListHeader = struct.Struct('<4sIBBBxQQQ')
assert ChunkListHeader.size == 0x24

Chunk = struct.Struct('<I32s')
assert Chunk.size == 0x24


def verify_chunklist(cnkpath):
    with open(cnkpath, 'rb') as f:
        hash_ctx = hashlib.sha256()
        data = f.read(ChunkListHeader.size)
        hash_ctx.update(data)
        magic, header_size, file_version, chunk_method, signature_method, chunk_count, chunk_offset, signature_offset = ChunkListHeader.unpack(data)
        assert magic == b'CNKL'
        assert header_size == ChunkListHeader.size
        assert file_version == 1
        assert chunk_method == 1
        assert signature_method in [1, 2]
        assert chunk_count > 0
        assert chunk_offset == 0x24
        assert signature_offset == chunk_offset + Chunk.size * chunk_count
        for _ in range(chunk_count):
            data = f.read(Chunk.size)
            hash_ctx.update(data)
            chunk_size, chunk_sha256 = Chunk.unpack(data)
            yield chunk_size, chunk_sha256
        digest = hash_ctx.digest()
        if signature_method == 1:
            data = f.read(256)
            assert len(data) == 256
            signature = int.from_bytes(data, 'little')
            plaintext = int(f'0x1{"f"*404}003031300d060960864801650304020105000420{"0"*64}', 16) | int.from_bytes(digest, 'big')
            assert pow(signature, 0x10001, Apple_EFI_ROM_public_key_1) == plaintext
        elif signature_method == 2:
            data = f.read(32)
            assert data == digest
            raise RuntimeError('Chunklist missing digital signature')
        else:
            raise NotImplementedError
        assert f.read(1) == b''


def get_session(args):
    headers = {
        'Host': 'osrecovery.apple.com',
        'Connection': 'close',
        'User-Agent': 'InternetRecovery/1.0',
    }

    headers, _ = run_query('http://osrecovery.apple.com/', headers)

    if args.verbose:
        print('Session headers:')
        for header in headers:
            print(f'{header}: {headers[header]}')

    for header in headers:
        if header.lower() == 'set-cookie':
            cookies = headers[header].split('; ')
            for cookie in cookies:
                if cookie.startswith('session='):
                    return cookie


    raise RuntimeError('No session in headers ' + str(headers))


def get_image_info(session, bid, mlb=MLB_ZERO, diag=False, os_type='default', cid=None):
    headers = {
        'Host': 'osrecovery.apple.com',
        'Connection': 'close',
        'User-Agent': 'InternetRecovery/1.0',
        'Cookie': session,
        'Content-Type': 'text/plain',
    }

    post = {
        'cid': generate_id(TYPE_SID, cid),
        'sn': mlb,
        'bid': bid,
        'k': generate_id(TYPE_K),
        'fg': generate_id(TYPE_FG)
    }

    if diag:
        url = 'http://osrecovery.apple.com/InstallationPayload/Diagnostics'
    else:
        url = 'http://osrecovery.apple.com/InstallationPayload/RecoveryImage'
        post['os'] = os_type

    headers, output = run_query(url, headers, post)

    output = output.decode('utf-8')
    info = {}
    for line in output.split('\n'):
        try:
            key, value = line.split(': ')
            info[key] = value
        except KeyError:
            continue
        except ValueError:
            continue

    for k in INFO_REQURED:
        if k not in info:
            raise RuntimeError(f'Missing key {k}')

    return info


def save_image(url, sess, filename='', directory='', threads=NUM_THREADS):
    purl = urlparse(url)
    base_headers = {
        'Host': purl.hostname,
        'User-Agent': 'InternetRecovery/1.0',
        'Cookie': '='.join(['AssetToken', sess])
    }

    if not os.path.exists(directory):
        os.makedirs(directory)

    if filename == '':
        filename = os.path.basename(purl.path)
    if filename.find(os.sep) >= 0 or filename == '':
        raise RuntimeError('Invalid save path ' + filename)

    filepath = os.path.join(directory, filename)
    print(f'Saving {url} to {filepath} (using {threads} threads)...')

    # Probe file size and range support
    head_headers = dict(base_headers)
    head_headers['Range'] = 'bytes=0-0'
    req = Request(url=url, headers=head_headers)
    response = urlopen(req)
    resp_headers = {k.lower(): v for k, v in response.headers.items()}
    response.close()

    totalsize = -1
    supports_ranges = False

    if 'content-range' in resp_headers:
        supports_ranges = True
        totalsize = int(resp_headers['content-range'].split('/')[-1])
    elif 'content-length' in resp_headers:
        totalsize = int(resp_headers['content-length'])

    # Small files (< 4MB) or servers without range support download in 1 thread
    if not supports_ranges or totalsize < 4 * (2**20) or threads <= 1:
        headers = dict(base_headers)
        headers['Connection'] = 'close'
        with open(filepath, 'wb') as fh:
            response = run_query(url, headers, raw=True)
            size = 0
            while True:
                chunk = response.read(2**20)
                if not chunk:
                    break
                fh.write(chunk)
                size += len(chunk)
                print(f'\r{size / (2**20):.1f} MB downloaded...', end='')
                sys.stdout.flush()
            print('\nDownload complete!')
        return filepath

    # Pre-allocate target file
    with open(filepath, 'wb') as fh:
        fh.truncate(totalsize)

    # Split file into 2MB chunks for parallel workers
    chunk_size = 2 * (2**20)
    ranges = []
    for start in range(0, totalsize, chunk_size):
        end = min(start + chunk_size - 1, totalsize - 1)
        ranges.append((start, end))

    downloaded = 0
    lock = threading.Lock()
    oldterminalsize = 0

    def download_part(byte_range):
        nonlocal downloaded, oldterminalsize
        start, end = byte_range
        part_headers = dict(base_headers)
        part_headers['Range'] = f'bytes={start}-{end}'
        part_headers['Connection'] = 'keep-alive'

        for attempt in range(5):
            try:
                req = Request(url=url, headers=part_headers)
                with urlopen(req, timeout=30) as resp:
                    data = resp.read()
                if len(data) != (end - start + 1):
                    raise IOError("Incomplete chunk read")
                with lock:
                    with open(filepath, 'r+b') as fh:
                        fh.seek(start)
                        fh.write(data)
                    downloaded += len(data)
                    terminalsize = max(shutil.get_terminal_size().columns - TERMINAL_MARGIN, 0)
                    if oldterminalsize != terminalsize:
                        print(f'\r{"":<{terminalsize}}', end='')
                        oldterminalsize = terminalsize
                    progress = downloaded / totalsize
                    barwidth = terminalsize // 3
                    print(f'\r{downloaded / (2**20):.1f}/{totalsize / (2**20):.1f} MB ', end='')
                    if terminalsize > 55:
                        print(f'|{"=" * int(barwidth * progress):<{barwidth}}|', end='')
                    print(f' {progress*100:.1f}% downloaded', end='')
                    sys.stdout.flush()
                return
            except Exception:
                if attempt == 4:
                    raise

    with ThreadPoolExecutor(max_workers=threads) as executor:
        futures = [executor.submit(download_part, r) for r in ranges]
        for future in as_completed(futures):
            future.result()

    print('\nDownload complete!')
    return filepath


def verify_image(dmgpath, cnkpath):
    print('Verifying image with chunklist...')
    with open(dmgpath, 'rb') as dmgf:
        for cnkcount, (cnksize, cnkhash) in enumerate(verify_chunklist(cnkpath), 1):
            terminalsize = max(shutil.get_terminal_size().columns - TERMINAL_MARGIN, 0)
            print(f'\r{f"Chunk {cnkcount} ({cnksize} bytes)":<{terminalsize}}', end='')
            sys.stdout.flush()
            cnk = dmgf.read(cnksize)
            if len(cnk) != cnksize:
                raise RuntimeError(f'Invalid chunk {cnkcount} size')
            if hashlib.sha256(cnk).digest() != cnkhash:
                raise RuntimeError(f'Invalid chunk {cnkcount}: hash mismatch')
        if dmgf.read(1) != b'':
            raise RuntimeError('Invalid image: larger than chunklist')
        print('\nImage verification complete!')


def action_download(args):
    session = get_session(args)
    info = get_image_info(session, bid=args.board_id, mlb=args.mlb, diag=args.diagnostics, os_type=args.os_type)
    print(f'Downloading {info[INFO_PRODUCT]}...')
    cnkname = '' if args.basename == '' else args.basename + '.chunklist'
    cnkpath = save_image(info[INFO_SIGN_LINK], info[INFO_SIGN_SESS], cnkname, args.outdir, threads=1)
    dmgname = '' if args.basename == '' else args.basename + '.dmg'
    dmgpath = save_image(info[INFO_IMAGE_LINK], info[INFO_IMAGE_SESS], dmgname, args.outdir, threads=16)
    verify_image(dmgpath, cnkpath)
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=['download'])
    parser.add_argument('-o', '--outdir', type=str, default='com.apple.recovery.boot')
    parser.add_argument('-n', '--basename', type=str, default='')
    parser.add_argument('-b', '--board-id', type=str, default=RECENT_MAC)
    parser.add_argument('-m', '--mlb', type=str, default=MLB_ZERO)
    parser.add_argument('-e', '--code', type=str, default='')
    parser.add_argument('-os', '--os-type', type=str, default='default', choices=['default', 'latest'])
    parser.add_argument('-diag', '--diagnostics', action='store_true')
    parser.add_argument('-v', '--verbose', action='store_true')
    args = parser.parse_args()
    if args.code != '':
        args.mlb = mlb_from_eeee(args.code)
    if args.action == 'download':
        return action_download(args)


if __name__ == '__main__':
    sys.exit(main())
