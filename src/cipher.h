#ifndef CIPHER_H
#define CIPHER_H

#include "input.h"

#define DEBUG_CIPHER 1
#define URANDOM_FILE "/dev/urandom"

size_t calculate_plaintext_length(char* plaintext);
void cipher_plaintext(char* plaintext, char* private_key, size_t file_length);
char* generate_private_key(size_t file_length);
void save_private_key(char* private_key);
void run_cipher_otp(Filenames* filenames, Flags* flags);

#endif
