#include "cipher.h"

#include "decipher.h"

/*
        Function to initialize plaintext struct. It holds number
        of characters inside plaintext file and also its content
 */
Plaintext* init_plaintext_struct(char* plaintext_file) {
    char c;
    FILE* plain_ptr = NULL;
    Plaintext* pl = NULL;
    size_t file_length = 0;
    plain_ptr = fopen(plaintext_file, "r");
    if (plain_ptr == NULL) {
        fprintf(stderr, "%s[!]%s Failed to open plaintext file!\n", RED, RESET);
        return NULL;
    }
    // Get file length while we fit into a reasonable file buffer (8KB)
    while ((c = fgetc(plain_ptr)) != EOF && file_length < BUFSIZ) {
        file_length++;
    }
    rewind(plain_ptr);

    // Use flexible array member (FAM) and allocate memory for struct
    pl = (Plaintext*)calloc(
        1, sizeof(Plaintext) + sizeof(char) * (file_length + 1));
    if (pl == NULL) {
        fprintf(stderr,
                "%s[!]%s Memory allocation for plaintext struct failed!\n", RED,
                RESET);
        fclose(plain_ptr);
        return NULL;
    }
    // Save file content and length into a struct
    while ((c = fgetc(plain_ptr)) != EOF && file_length < BUFSIZ) {
        pl->plaintext[pl->file_length] = c;
        pl->file_length++;
    }
    pl->plaintext[file_length] = '\0';

    fclose(plain_ptr);
    return pl;
}

/*
    Cipher plaintext with a private key. Write ciphertext to a file
   (cipher.txt). Base64 encode all binary data for easy transfer
*/
int cipher_plaintext(Plaintext* pl, char* private_key) {
    printf(
        "%s[+]%s Ciphering plaintext...\n%s[+]%s Saving result to "
        "cipher.txt!\n",
        BLUE, RESET, BLUE, RESET);
    FILE* out_ptr = NULL;
    // Hold binary ciphertext string
    char ciphertext[pl->file_length + 1];
    // Open ciphertext file for writing
    out_ptr = fopen("cipher.txt", "w");
    if (out_ptr == NULL) {
        fprintf(stderr, "%s[!]%s Failed to write result to cipher.txt!\n", RED,
                RESET);
        return -1;
    }
    // XOR plaintext byte by byte with private key
    for (size_t i = 0; i < pl->file_length; i++) {
        ciphertext[i] = pl->plaintext[i] ^ private_key[i];
    }
    ciphertext[pl->file_length + 1] = '\0';
    // Base64 encode ciphertext and write data into a file
    if (openssl_base64e_wrapper(out_ptr, ciphertext, pl->file_length) == -1) {
        fclose(out_ptr);
        return -1;
    }

    fclose(out_ptr);
    return 0;
}

/*
        Basic encoding wrapper around openssl's base64 BIO to
        correctly handle any errors or NULLs. Write output to file
*/
int openssl_base64e_wrapper(FILE* ptr, char* text, size_t file_length) {
    BIO *bio_file = NULL, *bio_stdout = NULL, *b64 = NULL, *b64_stdout = NULL;
    int status = -1;
    b64 = BIO_new(BIO_f_base64());
    if (b64 == NULL) goto cleanup;
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    bio_file = BIO_new_fp(ptr, BIO_NOCLOSE);
    if (bio_file == NULL) goto cleanup;
    BIO_push(b64, bio_file);
    // Write data (text) through b64 to encode into bio_file
    if (BIO_write(b64, text, file_length) <= 0) goto cleanup;
    if (BIO_flush(b64) <= 0) goto cleanup;
#if DEBUG_CIPHER
    printf("%s[DEBUG]%s ", YELLOW, RESET);
    b64_stdout = BIO_new(BIO_f_base64());
    BIO_set_flags(b64_stdout, BIO_FLAGS_BASE64_NO_NL);
    if (b64_stdout == NULL) goto cleanup;
    bio_stdout = BIO_new_fp(stdout, BIO_NOCLOSE);
    if (bio_stdout == NULL) goto cleanup;
    BIO_push(b64_stdout, bio_stdout);
    // Write data (text) through b64 to encode into bio_stdout
    if (BIO_write(b64_stdout, text, file_length) <= 0) goto cleanup;
    if (BIO_flush(b64_stdout) <= 0) goto cleanup;
    printf("\n");
#endif
    status = 0;
cleanup:
    if (b64) BIO_free(b64);
    if (bio_file) BIO_free(bio_file);
    if (b64_stdout) BIO_free(b64_stdout);
    if (bio_stdout) BIO_free(bio_stdout);
    return status;
}

/*
        Use a cryptographically secure pseudorandom number generator (CSPRNG)
        to generate a private key. In UNIX it will be /dev/urandom character
        special file
*/
char* generate_private_key(size_t file_length) {
    printf("%s[+]%s Generating private key...\n", BLUE, RESET);
    char c;
    FILE* rand_ptr = NULL;
    size_t bytes_read = 0;
    char* private_key = (char*)malloc(sizeof(char) * file_length + 1);
    if (private_key == NULL) {
        fprintf(stderr, "%s[!]%s Memory allocation for private key failed!\n",
                RED, RESET);
        return NULL;
    }
    rand_ptr = fopen(URANDOM_FILE, "rb");
    if (rand_ptr == NULL) {
        fprintf(stderr, "%s[!]%s Failed to open %s file!\n", RED, RESET,
                URANDOM_FILE);
        free(private_key);
        return NULL;
    }
    // Read enough bytes to use as a private key
    while (bytes_read < file_length) {
        c = fgetc(rand_ptr);
        private_key[bytes_read] = c;
        bytes_read++;
    }
    // Do not forget to correctly end the string
    private_key[bytes_read] = '\0';
#if DEBUG_CIPHER
    printf("%s[DEBUG]%s Bytes read from %s: %zu\n", YELLOW, RESET, URANDOM_FILE,
           bytes_read);
#endif
    fclose(rand_ptr);
    return private_key;
}

/* Get size of base64 based on binary. Examples:
        light w 7 -> bGlnaHQgdw== 12 = (7 + 2) / 3 * 4
        light wo 8 -> bGlnaHQgd28= 12 = (8 + 1) / 3 * 4
        light wor 9 -> bGlnaHQgd29y 12 = 9 / 3 * 4
*/
// size_t get_real_size(char* b64, size_t b64_len) {
size_t get_b64_size_from_binary(size_t binary_len) {
    size_t pad = binary_len % 3;
    if (pad == 1) pad += 2;
    if (pad == 2) pad += 1;
    size_t size = (binary_len + pad) / 3 * 4;
    return size;
}

/*
        Write private key to a file (private_key.txt). Base64
        encode all binary data for easy transfer
*/
int save_private_key(char* private_key, size_t file_length) {
    printf("%s[+]%s Saving private key to private_key.txt!\n", BLUE, RESET);
    FILE* key_ptr = NULL;
    key_ptr = fopen("private_key.txt", "w");
    if (key_ptr == NULL) {
        fprintf(stderr,
                "%s[!]%s Failed to write private key to private_key.txt!\n",
                RED, RESET);
        return -1;
    }

    // Base64 encode binary key data and write it to a file
    if (openssl_base64e_wrapper(key_ptr, private_key, file_length) == -1) {
        fclose(key_ptr);
        return -1;
    }
    fclose(key_ptr);
    return 0;
}

// Run OTP in cipher mode.
void run_cipher_otp(Filenames* filenames, Flags* flags) {
    Plaintext* pl = NULL;
    char* private_key = NULL;
    pl = init_plaintext_struct(filenames->plaintext);
    if (pl == NULL) return;
#if DEBUG_CIPHER
    printf("%s[DEBUG]%s Plaintext file length: %zu\n", YELLOW, RESET,
           pl->file_length);
#endif
    if (flags->k == 1) {
        private_key = generate_private_key(pl->file_length);
        if (private_key == NULL) goto cleanup;
        if (save_private_key(private_key, pl->file_length) == -1) goto cleanup;
    } else if (flags->g == 1) {
        size_t real_size = get_b64_size_from_binary(pl->file_length);
        private_key = get_private_key(filenames->key, real_size);
        if (private_key == NULL) goto cleanup;
    }
    if (cipher_plaintext(pl, private_key) == -1) goto cleanup;
cleanup:
    if (private_key) free(private_key);
    if (pl) free(pl);
}
