# mdata4

A rewrite of the mdata3 project using stronger encryption.
Local OTP codes and a small encrypted vault. One Python file, stdlib only.

```
python3 mdata4.py
```

First run asks for a passphrase twice and creates `data_otp` and `data_vault` next to the script.

```
1  generate OTP codes     (lines are name:secret)
2  search the vault       (matching line + next six)
3  edit OTP pairs in vim
4  edit vault in vim
e  exit
```

`:w` / `:wq` save back encrypted. `:q!` discards. Idle timeout is 30 seconds.

Set `path_to_editor` near the top of the file if vim is not at `/usr/bin/vim`. Needs Python 3.6+ with `hashlib.scrypt`. Hobby project — a strong passphrase is doing the real work.
