#ifndef INPUT_H
#define INPUT_H

#include <getopt.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define DEBUG_INPUT 1
#define BLUE "\e[0;34m"
#define RED "\e[0;31m"
#define YELLOW "\e[0;33m"
#define RESET "\e[0m"

typedef struct {
    char* ciphertext;
    char* plaintext;
    char* key;
} Filenames;

typedef struct {
    int c;
    int d;
    int k;
    int g;
    int q;
    int w;
} Flags;

void parse_args(int argc, char* argv[]);
void print_help(void);
void validate_args(Filenames* filenames, Flags* flags);

#endif
