#ifndef CIPHER_H
#define CIPHER_H

#include "input.h"

#define DEBUG_CIPHER 1
#define URANDOM_FILE "/dev/urandom"

typedef struct {
    size_t file_length;
    char plaintext[];
} Plaintext;

Plaintext* init_plaintext_struct(char* plaintext_file);
int cipher_plaintext(Plaintext* pl, char* private_key);
int openssl_base64e_wrapper(FILE* ptr, char* text, size_t file_length);
char* generate_private_key(size_t file_length);
size_t get_b64_size_from_binary(size_t binary_len);
int save_private_key(char* private_key, size_t file_length);
void run_cipher_otp(Filenames* filenames, Flags* flags);

#endif
