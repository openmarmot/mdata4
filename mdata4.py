#!/usr/bin/env python3
'''
module : mdata4.py
Language : Python 3.x

OTP and secret vault. Successor to mdata3.

otp file syntax:
description1:otp_secret_1
description2:otp_secret_2

vault file syntax: no limitations

Plaintext exists only in memory, and only for the operation that needs it.
Edits feed vim on stdin (`vim -`) and take :w back on a pipe — no named temp file.

Stdlib only. No pip packages.
'''

import base64
import fcntl
import getpass
import hashlib
import hmac
import json
import os
import select
import struct
import subprocess
import sys
import time

# path to your favorite editor.
# this will be correct for most linux and most apple os
path_to_editor = '/usr/bin/vim'

# version number to make it easier to tell what code version you are running
mdata_version = 4.3



IDLE_TIMEOUT_SEC = 30

# on-disk format v2: scrypt + HMAC-SHA256-CTR + HMAC-SHA256 (encrypt-then-mac)
MAGIC = b'MDATA4'
FORMAT_VERSION = 2
SALT_LEN = 16
NONCE_LEN = 16
TAG_LEN = 32
KEY_LEN = 32
SCRYPT_N_LOG2 = 16
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 256 * 1024 * 1024

# magic, version, n_log2, r, p  then salt
_PREFIX = struct.Struct('!6sBBBB')
_HEADER_LEN = _PREFIX.size + SALT_LEN

APP_DIR = os.path.dirname(os.path.abspath(__file__))
OTP_FILE_NAME = os.path.join(APP_DIR, 'data_otp')
VAULT_FILE_NAME = os.path.join(APP_DIR, 'data_vault')

# held only so timeout / Ctrl-C can wipe them
_passphrase = None
_open_lines = None


#------------------------------------------------------------------------------
def check_if_file_exists(file_name):
    '''checks if file exists; returns a bool'''
    return os.path.exists(file_name)


#------------------------------------------------------------------------------
def wipe_bytes(buf):
    '''overwrite a bytearray in place'''
    if buf is None:
        return
    for i in range(len(buf)):
        buf[i] = 0
    buf.clear()


#------------------------------------------------------------------------------
def wipe_lines(lines):
    '''drop references to decrypted strings'''
    if lines is None:
        return
    for i in range(len(lines)):
        lines[i] = ''
    lines.clear()


#------------------------------------------------------------------------------
def die(message=None, exit_code=0):
    '''wipe secrets, optionally print a message, and exit'''
    global _passphrase, _open_lines
    wipe_lines(_open_lines)
    _open_lines = None
    wipe_bytes(_passphrase)
    _passphrase = None
    if exit_code == 0:
        os.system('clear')
        if message:
            print(message)
        print('Please close this console for security. Goodbye!')
    else:
        if message:
            print(message)
    sys.exit(exit_code)


#------------------------------------------------------------------------------
def get_input_with_timeout(prompt, timeout):
    '''Get input with a timeout, returns None if timeout occurs'''
    print(prompt, end='', flush=True)
    ready, _, _ = select.select([sys.stdin], [], [], timeout)
    if ready:
        return sys.stdin.readline().rstrip('\r\n')
    return None


#------------------------------------------------------------------------------
def ask(prompt):
    '''prompt with idle timeout; timeout exits the program'''
    value = get_input_with_timeout(prompt, IDLE_TIMEOUT_SEC)
    if value is None:
        die('Timeout.')
    return value


#------------------------------------------------------------------------------
def pause(prompt='Hit enter to continue'):
    ask(prompt)


#------------------------------------------------------------------------------
def derive_keys(passphrase, salt, n_log2, r, p):
    '''scrypt -> (enc_key, mac_key) as bytearrays'''
    material = bytearray(hashlib.scrypt(
        bytes(passphrase),
        salt=salt,
        n=1 << n_log2,
        r=r,
        p=p,
        dklen=KEY_LEN * 2,
        maxmem=SCRYPT_MAXMEM,
    ))
    enc_key = bytearray(material[:KEY_LEN])
    mac_key = bytearray(material[KEY_LEN:])
    wipe_bytes(material)
    return enc_key, mac_key


#------------------------------------------------------------------------------
def hmac_ctr_keystream(key, nonce, length):
    '''HMAC-SHA256 counter mode keystream'''
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hmac.new(key, nonce + struct.pack('>Q', counter), hashlib.sha256).digest())
        counter += 1
    return out[:length]


#------------------------------------------------------------------------------
def xor_bytes(data, keystream):
    return bytes(a ^ b for a, b in zip(data, keystream))


#------------------------------------------------------------------------------
def serialize_lines(lines):
    return json.dumps(list(lines), ensure_ascii=False, separators=(',', ':')).encode('utf-8')


#------------------------------------------------------------------------------
def deserialize_lines(blob):
    if not blob:
        return []
    data = json.loads(blob.decode('utf-8'))
    if not isinstance(data, list) or not all(isinstance(x, str) for x in data):
        raise ValueError('payload is not a list of strings')
    return data


#------------------------------------------------------------------------------
def encrypt_data_array(data, passphrase):
    '''encrypt a list of strings; returns the binary file payload'''
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    header = _PREFIX.pack(MAGIC, FORMAT_VERSION, SCRYPT_N_LOG2, SCRYPT_R, SCRYPT_P) + salt

    enc_key, mac_key = derive_keys(passphrase, salt, SCRYPT_N_LOG2, SCRYPT_R, SCRYPT_P)
    try:
        plaintext = serialize_lines(data)
        keystream = hmac_ctr_keystream(enc_key, nonce, len(plaintext))
        ciphertext = xor_bytes(plaintext, keystream)
        wipe_bytes(keystream)
        tag = hmac.new(mac_key, header + nonce + ciphertext, hashlib.sha256).digest()
    finally:
        wipe_bytes(enc_key)
        wipe_bytes(mac_key)
    return header + nonce + ciphertext + tag


#------------------------------------------------------------------------------
def decrypt_data_array(blob, passphrase):
    '''decrypt a binary file payload to a list of strings'''
    if len(blob) < _HEADER_LEN + NONCE_LEN + TAG_LEN:
        raise ValueError('file is too short')

    magic, version, n_log2, r, p = _PREFIX.unpack(blob[:_PREFIX.size])
    if magic != MAGIC:
        raise ValueError('not an mdata4 file')
    if version != FORMAT_VERSION:
        raise ValueError('unsupported file version')
    if n_log2 < 10 or n_log2 > 20 or r < 1 or p < 1:
        raise ValueError('unsupported kdf parameters')

    salt = blob[_PREFIX.size:_HEADER_LEN]
    header = blob[:_HEADER_LEN]
    nonce = blob[_HEADER_LEN:_HEADER_LEN + NONCE_LEN]
    tag = blob[-TAG_LEN:]
    ciphertext = blob[_HEADER_LEN + NONCE_LEN:-TAG_LEN]

    enc_key, mac_key = derive_keys(passphrase, salt, n_log2, r, p)
    try:
        expected = hmac.new(mac_key, header + nonce + ciphertext, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, tag):
            raise ValueError('Decryption error!')
        keystream = hmac_ctr_keystream(enc_key, nonce, len(ciphertext))
        plaintext = xor_bytes(ciphertext, keystream)
        wipe_bytes(keystream)
    finally:
        wipe_bytes(enc_key)
        wipe_bytes(mac_key)
    try:
        return deserialize_lines(plaintext)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError('Decryption error!') from exc


#------------------------------------------------------------------------------
def write_bytes_atomic(file_name, payload):
    '''write ciphertext via a same-directory temp file, mode 0600'''
    directory = os.path.dirname(os.path.abspath(file_name)) or '.'
    fd, tmp_name = _mkstemp_0600(directory)
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, file_name)
        tmp_name = None
    finally:
        if tmp_name is not None and os.path.exists(tmp_name):
            os.remove(tmp_name)
    try:
        os.chmod(file_name, 0o600)
    except OSError:
        pass


#------------------------------------------------------------------------------
def _mkstemp_0600(directory):
    '''create a 0600 temp file; it holds ciphertext only'''
    for _ in range(16):
        tmp_name = os.path.join(directory, '.mdata4_' + os.urandom(8).hex() + '.tmp')
        try:
            fd = os.open(tmp_name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            return fd, tmp_name
        except FileExistsError:
            continue
    raise OSError('could not create temp file')


#------------------------------------------------------------------------------
def encrypt_array_and_write_file(data, file_name, passphrase):
    '''encrypt array and write to file'''
    payload = encrypt_data_array(data, passphrase)
    write_bytes_atomic(file_name, payload)


#------------------------------------------------------------------------------
def decrypt_file(file_name, passphrase):
    '''decrypt file, returning the data array'''
    try:
        with open(file_name, 'rb') as handle:
            blob = handle.read()
    except FileNotFoundError:
        print('File ' + file_name + ' not found')
        die(exit_code=1)
    try:
        return decrypt_data_array(blob, passphrase)
    except ValueError as exc:
        die(str(exc), exit_code=1)


#------------------------------------------------------------------------------
def load_lines(file_name, passphrase):
    '''decrypt into _open_lines so a timeout can wipe them'''
    global _open_lines
    wipe_lines(_open_lines)
    _open_lines = decrypt_file(file_name, passphrase)
    return _open_lines


#------------------------------------------------------------------------------
def release_lines():
    global _open_lines
    wipe_lines(_open_lines)
    _open_lines = None


#------------------------------------------------------------------------------
def initialize_files(file_name_array, passphrase):
    '''checks that the data files exist, if not create them'''
    for name in file_name_array:
        if not check_if_file_exists(name):
            print(os.path.basename(name) + ' does not exist. creating..')
            encrypt_array_and_write_file([], name, passphrase)


#------------------------------------------------------------------------------
def verify_existing_file(file_name_array, passphrase):
    '''decrypt one existing file and wipe it, so a bad passphrase fails now'''
    for name in file_name_array:
        if check_if_file_exists(name):
            load_lines(name, passphrase)
            release_lines()
            return True
    return False


#------------------------------------------------------------------------------
def totp_now(secret, digits=6, timestep=30):
    '''RFC 6238 TOTP (SHA-1), Base32 secret like Google Authenticator'''
    cleaned = secret.strip().replace(' ', '').replace('-', '').upper()
    pad = (-len(cleaned)) % 8
    key = base64.b32decode(cleaned + ('=' * pad), casefold=True)
    counter = int(time.time()) // timestep
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    binary = int.from_bytes(digest[offset:offset + 4], 'big') & 0x7FFFFFFF
    return f'{binary % (10 ** digits):0{digits}d}'


#------------------------------------------------------------------------------
def print_otp_codes(file_name, passphrase):
    '''generates and prints otp codes'''
    data = load_lines(file_name, passphrase)
    try:
        if not data:
            print('No OTP entries.')
            return
        for entry in data:
            key_pair = entry.split(':')
            if len(key_pair) == 2:
                try:
                    print(key_pair[0], totp_now(key_pair[1]))
                except Exception as exc:
                    print(f'An error occurred: {exc}')
                    print('OTP error with ' + key_pair[0] + ' code')
            else:
                print('WARN : malformed otp data.')
                print('-Correct format-')
                print('name1:secret1')
                print('name2:secret2')
                print('-------------')
    finally:
        release_lines()


#------------------------------------------------------------------------------
def print_search_results(file_name, passphrase, keyword):
    '''searches an array of strings for a keyword and then prints the neighboring strings'''
    if keyword == '':
        print('Empty keyword.')
        return
    data = load_lines(file_name, passphrase)
    try:
        found = False
        for i in range(len(data)):
            if keyword in data[i]:
                found = True
                print('------------------------------------')
                for line in data[i:i + 7]:
                    print(line)
                print('------------------------------------')
        if not found:
            print('No matches.')
    finally:
        release_lines()


#------------------------------------------------------------------------------
def resolve_editor():
    '''return an executable editor path, or None'''
    editor = path_to_editor
    if os.path.isfile(editor) and os.access(editor, os.X_OK):
        return editor
    for folder in os.environ.get('PATH', '').split(os.pathsep):
        candidate = os.path.join(folder, editor)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


#------------------------------------------------------------------------------
def _editor_is_vim(editor):
    return os.path.basename(editor) in ('vim', 'vim.basic', 'vim.tiny', 'nvim', 'vi')


#------------------------------------------------------------------------------
def vim_stdin_argv(editor, extra_commands=None):
    '''
    vim -  reads the buffer from stdin (like echo text | vim -).
    :w is hooked to write the buffer to fd 3, a pipe back to us.
    '''
    write_cmd = (
        'autocmd BufWriteCmd mdata4-edit '
        'nested silent write! /dev/fd/3 | set nomodified'
    )
    argv = [
        editor, '-n', '-i', 'NONE',
        '-c', 'set noswapfile nobackup nowritebackup noundofile undolevels=-1',
        '-c', 'file mdata4-edit',
        '-c', 'set buftype=acwrite',
        '-c', write_cmd,
        '-c', 'set nomodified',
        '-c', 'echo ":w saves to vault   :q! discards"',
    ]
    if extra_commands:
        for command in extra_commands:
            argv += ['-c', command]
    argv.append('-')
    return argv


#------------------------------------------------------------------------------
def _read_pipe_until_closed(fd, proc):
    chunks = []
    while True:
        timeout = 0.2 if proc.poll() is None else 0.0
        ready, _, _ = select.select([fd], [], [], timeout)
        if ready:
            piece = os.read(fd, 65536)
            if not piece:
                break
            chunks.append(piece)
        elif proc.poll() is not None:
            ready, _, _ = select.select([fd], [], [], 0.0)
            if not ready:
                break
    return b''.join(chunks)


#------------------------------------------------------------------------------
def _lines_from_vim_save(blob):
    '''parse a :w payload; None means the user discarded (or :w failed)'''
    if not blob:
        return None
    text = blob.decode('utf-8')
    if text.endswith('\n'):
        text = text[:-1]
    return text.split('\n')


#------------------------------------------------------------------------------
def edit_via_vim_stdin(editor, lines, extra_commands=None):
    '''
    pipe plaintext into vim on stdin; :w comes back on fd 3.
    returns a new line list, or None if the edit was discarded.
    '''
    save_r, save_w = os.pipe()
    os.set_inheritable(save_w, True)
    # vim opens /dev/fd/3 on :w. That fd must survive spawn (pass_fds
    # is applied after preexec_fn, so 3 has to be listed explicitly).
    try:
        os.fstat(3)
    except OSError:
        placeholder = os.open(os.devnull, os.O_RDWR)
        if placeholder != 3:
            os.dup2(placeholder, 3)
            os.close(placeholder)
    os.set_inheritable(3, True)

    def attach_save_fd():
        os.dup2(save_w, 3)
        flags = fcntl.fcntl(3, fcntl.F_GETFD)
        fcntl.fcntl(3, fcntl.F_SETFD, flags & ~fcntl.FD_CLOEXEC)
        if save_w != 3:
            os.close(save_w)

    payload = ''.join(line + '\n' for line in lines).encode('utf-8')
    keep = (3,) if save_w == 3 else (3, save_w)
    proc = subprocess.Popen(
        vim_stdin_argv(editor, extra_commands),
        stdin=subprocess.PIPE,
        pass_fds=keep,
        preexec_fn=attach_save_fd,
    )
    os.close(save_w)
    try:
        proc.stdin.write(payload)
        proc.stdin.close()
        saved = _read_pipe_until_closed(save_r, proc)
        proc.wait()
    finally:
        try:
            os.close(save_r)
        except OSError:
            pass
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    return _lines_from_vim_save(saved)


#------------------------------------------------------------------------------
def edit_data_array(file_name, passphrase, extra_commands=None):
    '''decrypt, edit in vim via stdin, encrypt if :w was used'''
    editor = resolve_editor()
    if editor is None:
        print('Editor not found: ' + path_to_editor)
        pause()
        return
    if not _editor_is_vim(editor):
        print('This build expects vim (path_to_editor).')
        pause()
        return

    data = load_lines(file_name, passphrase)
    try:
        new_data = edit_via_vim_stdin(editor, data, extra_commands)
        wipe_lines(data)
        release_lines()
        if new_data is None:
            print('No save. Vault not changed.')
            return
        encrypt_array_and_write_file(new_data, file_name, passphrase)
        wipe_lines(new_data)
    finally:
        release_lines()


#------------------------------------------------------------------------------
def read_passphrase():
    '''read the passphrase without echoing. confirm when creating a new vault.'''
    try:
        first = getpass.getpass('Enter PassPhrase: ')
    except (EOFError, KeyboardInterrupt):
        print()
        die(exit_code=1)
    if first == '':
        print('Passphrase cannot be empty.')
        sys.exit(1)

    creating = (not check_if_file_exists(OTP_FILE_NAME)) and (
        not check_if_file_exists(VAULT_FILE_NAME)
    )
    if creating:
        try:
            second = getpass.getpass('Confirm PassPhrase: ')
        except (EOFError, KeyboardInterrupt):
            print()
            die(exit_code=1)
        if not hmac.compare_digest(first, second):
            print('Passphrases do not match.')
            sys.exit(1)

    return bytearray(first.encode('utf-8'))


#------------------------------------------------------------------------------
def main():
    global _passphrase

    print('===================================')
    print(f'    Marmot Data {mdata_version}')
    _passphrase = read_passphrase()

    os.system('clear')

    initialize_files([OTP_FILE_NAME, VAULT_FILE_NAME], _passphrase)
    verify_existing_file([VAULT_FILE_NAME, OTP_FILE_NAME], _passphrase)

    while True:
        os.system('clear')
        print('===================================')
        print(f'    Marmot Data {mdata_version}')
        print('    e - Exit')
        print('    1 - Generate OTP Codes')
        print('    2 - Search Secret Vault')
        print('    3 - Edit OTP name:secret pairs')
        print('    4 - Edit Secret Vault data')

        selection = get_input_with_timeout('Enter selection: ', IDLE_TIMEOUT_SEC)
        if selection is None or selection == 'e':
            die()
        elif selection == '1':
            print_otp_codes(OTP_FILE_NAME, _passphrase)
            pause()
        elif selection == '2':
            print_search_results(VAULT_FILE_NAME, _passphrase, ask('Enter Search Keyword: '))
            pause()
        elif selection == '3':
            edit_data_array(OTP_FILE_NAME, _passphrase)
        elif selection == '4':
            edit_data_array(VAULT_FILE_NAME, _passphrase)


#------------------------------------------------------------------------------
if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print()
        die()
    except Exception as exc:
        die('Error: ' + str(exc), exit_code=1)
