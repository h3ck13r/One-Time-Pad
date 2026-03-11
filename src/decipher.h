#ifndef DECIPHER_H
#define DECIPHER_H

#include "input.h"

#define DEBUG_DECIPHER 1

typedef struct {
    size_t file_length;
    char ciphertext[];
} Ciphertext;

Ciphertext* init_ciphertext_struct(char* ciphertext_file);
int decipher_ciphertext(Ciphertext* ci, char* private_key);
int openssl_base64d_wrapper(char* input_str, char* output_str,
                            size_t file_length);
char* get_private_key(char* private_key_file, size_t file_length);
size_t get_real_size(char* b64, size_t b64_len);
size_t get_binary_size_from_b64(char* b64, size_t b64_len);
void run_decipher_otp(Filenames* filenames);

#endif
