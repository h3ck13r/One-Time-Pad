# One-Time-Pad


## Description

[One Time Pad](https://en.wikipedia.org/wiki/One-time_pad) writte in C. **The one-time pad (OTP)** is an encryption technique that cannot be cracked in cryptography. When following a specific set of requirements (see wiki), OTP is the only known encryption system that is mathematically proven to be unbreakable under the principles of information theory.

This version is using **the exclusive or (XOR)** operation to combine the plaintext and the key elements, and is especially attractive since it usually s a native machine instruction and is therefore very fast.

## Features

  [X] - Supports **cipher mode** to encrypt any character (letters, numbers, special characters).<br>
  [X] - Supports **decipher mode** to decrypt a ciphertext with a private key.<br>
  [X] - Uses openssl's **base64 encoding/decoding** to safely transfer bytes without breaking any terminal/output.<br>
  [X] - Reads **/dev/urandom** CSPRNG to take necessary amount of bytes.<br>

## Requirements

Developed and tested on **Linux Mint** and **amd64** architecture. Hence needs **/dev/urandom** for bytes and **openssl** for linking.

```bash
NAME="Linux Mint"
VERSION="22.1 (Xia)"
ID=linuxmint
ID_LIKE="ubuntu debian"
PRETTY_NAME="Linux Mint 22.1"
VERSION_ID="22.1"
HOME_URL="https://www.linuxmint.com/"
SUPPORT_URL="https://forums.linuxmint.com/"
BUG_REPORT_URL="http://linuxmint-troubleshooting-guide.readthedocs.io/en/latest/"
PRIVACY_POLICY_URL="https://www.linuxmint.com/"
VERSION_CODENAME=xia
UBUNTU_CODENAME=noble
```

## Usage

```bash
make otp
./otp -h
```

This will output help menu with examples.

```bash
Usage: otp [-c] [-d] [-k] [-g filename] [-q filename] [-w filename][-h]

OTP (one time pad) is an encryption technique that cannot be cracked in cryptography.
You run it in either cipher or decipher mode and provide appropriate options/flags.

-c => Run one time pad in cipher mode. Program writes result into "cipher.txt" file.
-d => Run one time pad in decipher mode. Program writes result into "plain.txt" file.
-k => (Cipher mode) Generate a secret key. It is recommended to always use this option since it uses CSPRNG (a cryptographically secure pseudorandom number generator). After generating the key, the program will write it to "private_key.txt" file.
-g => (Cipher & Decipher modes) Provide a file with secret key to use for cipher/decipher.
Note, that it is your responsibility to make it random and valid for cipher operations.
-q => (Cipher mode) Provide a file with plaintext to cipher via OTP. You SHOULD use this option when running in cipher mode.
-w => (Decipher mode) Provide a file with ciphertext to decipher via OTP. You SHOULD use this option when running in decipher mode.
-h => Help menu to see this message.

Examples:

./otp -c -k -q ./txt/plain.txt => Run OTP in cipher mode, generate a random private key for ciphering.
./otp -c -g ./private_key.txt -q ./txt/plain.txt => Run OTP in cipher mode, use provided private key for ciphering.
./otp -d -g ./private_key.txt -w ./cipher.txt => Run OTP in decipher mode, use provided private key for deciphering.
```

## Ciphering

Run OTP in cipher mode to generate **private_key.txt** and **cipher.txt** from a provided **plaintext file**.

![cipher.gif](screenshots/cipher.gif)

## Deciphering

Run OTP in decipher mode to generate **plain.txt** from provided **private_key.txt** and **cipher.txt**.

![decipher.gid](screenshots/decipher.gif)
