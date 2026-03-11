#include "decipher.h"

/*
    Function to initialize ciphertext struct. It holds number
    of characters inside ciphertext file and also its content
*/
Ciphertext* init_ciphertext_struct(char* ciphertext_file) {
    char c;
    FILE* cipher_ptr = NULL;
    Ciphertext* ci = NULL;
    size_t file_length = 0;
    cipher_ptr = fopen(ciphertext_file, "r");
    if (cipher_ptr == NULL) {
        fprintf(stderr, "%s[!]%s Failed to open ciphertext file!\n", RED,
                RESET);
        return NULL;
    }
    // Get file length while we fit into a reasonable file buffer (8KB)
    while ((c = fgetc(cipher_ptr)) != EOF && file_length < BUFSIZ) {
        file_length++;
    }

    rewind(cipher_ptr);

    // Use flexible array member (FAM) and allocate memory for struct
    ci = (Ciphertext*)calloc(
        1, sizeof(Ciphertext) + sizeof(char) * (file_length + 1));
    if (ci == NULL) {
        fprintf(stderr,
                "%s[!]%s Memory allocation for decipher struct failed!\n", RED,
                RESET);
        fclose(cipher_ptr);
        return NULL;
    }

    // Save file content and length into a struct
    while ((c = fgetc(cipher_ptr)) != EOF && file_length < BUFSIZ) {
        ci->ciphertext[ci->file_length] = c;
        ci->file_length++;
    }
    ci->ciphertext[file_length] = '\0';

    fclose(cipher_ptr);
    return ci;
}

/*
    Decipher ciphertext with a private key. Write plaint to a file
   (plain.txt). Base64 decode all binary data
*/
int decipher_ciphertext(Ciphertext* ci, char* private_key) {
    printf(
        "%s[+]%s Deciphering ciphertext...\n%s[+]%s Saving result to "
        "plain.txt!\n",
        BLUE, RESET, BLUE, RESET);
    FILE* out_ptr = NULL;
    // Size of a binary string behind base64
    size_t real_size = 0;
    size_t char_count = 0;
    real_size = get_binary_size_from_b64(ci->ciphertext, ci->file_length);
    // Hold human-readable plaintext string
    char plaintext[real_size + 1];
    // Hold binary ciphertext string
    char ciphertext[real_size + 1];
    // Open plaintext file for writing
    out_ptr = fopen("plain.txt", "w");
    if (out_ptr == NULL) {
        fprintf(stderr, "%s[!]%s Failed to write result to plain.txt!\n", RED,
                RESET);
        return -1;
    }

    // Base64 decode ci->ciphertext and push data into ciphertext string
    if (openssl_base64d_wrapper(ci->ciphertext, ciphertext, ci->file_length) ==
        -1) {
        fclose(out_ptr);
        return -1;
    }
    ciphertext[real_size + 1] = '\0';

    for (size_t i = 0; i < real_size; i++) {
        plaintext[i] = ciphertext[i] ^ private_key[i];
    }
    plaintext[real_size + 1] = '\0';

    while (char_count < real_size) {
        putc(plaintext[char_count], out_ptr);
        char_count++;
    }

    fclose(out_ptr);
    return 0;
}

/*
        Basic decoding wrapper around openssl's base64 BIO to
        correctly handle any errors or NULLs. Write output to a string
*/
int openssl_base64d_wrapper(char* input_str, char* output_str,
                            size_t file_length) {
    int status = -1;
    BIO *b64 = NULL, *mem = NULL;
    b64 = BIO_new(BIO_f_base64());
    if (b64 == NULL) goto cleanup;
    BIO_set_flags(b64, BIO_FLAGS_BASE64_NO_NL);
    mem = BIO_new(BIO_s_mem());
    if (mem == NULL) goto cleanup;
    BIO_push(b64, mem);
    // Write data (input_str) into a memory BIO for decoding
    if (BIO_write(mem, input_str, file_length) <= 0) goto cleanup;
    // Read data (output_str) through b64 to decode into mem
    if (BIO_read(b64, output_str, file_length) <= 0) goto cleanup;
    if (BIO_flush(b64) <= 0) goto cleanup;

    status = 0;
cleanup:
    if (b64) BIO_free(b64);
    if (mem) BIO_free(mem);
    return status;
}

/*
    Grab and save private key from a file. We assume that
    the private key length is equal to plaintext/ciphertext
*/
char* get_private_key(char* private_key_file, size_t file_length) {
    printf("%s[+]%s Grabbing and decoding private key...\n", BLUE, RESET);
    char c;
    size_t char_count = 0;
    // Size of a binary string behind base64
    size_t real_size = 0;
    FILE* private_ptr = NULL;
    char* b64_private_key = NULL;
    char* private_key = NULL;
    private_ptr = fopen(private_key_file, "r");
    if (private_ptr == NULL) {
        fprintf(stderr, "%s[!]%s Failed to open %s file!\n", RED, RESET,
                private_key_file);
        return NULL;
    }
    // Allocate memory for b64 encoded private key
    b64_private_key = (char*)malloc(sizeof(char) * (file_length + 1));
    if (b64_private_key == NULL) {
        fprintf(stderr,
                "%s[!]%s Memory allocation for b64 private key failed!\n", RED,
                RESET);
        goto cleanup;
    }

    // Read b64 encoded private key into our string
    while ((c = fgetc(private_ptr)) != EOF && char_count < BUFSIZ) {
        b64_private_key[char_count] = c;
        char_count++;
    }
	b64_private_key[char_count] = '\0';
    // Allocate memory for binary private key
    real_size = get_binary_size_from_b64(b64_private_key, char_count);

    // If contents of files have different sizes. Notice that this OTP
    // version demands private key to be the same size as plaintext / ciphertext
    if (file_length != char_count) {
        fprintf(stderr,
                "%s[!]%s Plaintext / Ciphertext and private key "
                "file lengths are different! (%zu and %zu)\n",
                RED, RESET, file_length, char_count);
        goto cleanup;
    }

    private_key = (char*)malloc(sizeof(char) * real_size);
    if (private_key == NULL) {
        fprintf(stderr, "%s[!]%s Memory allocation for private key failed!\n",
                RED, RESET);
        goto cleanup;
    }

#if DEBUG_DECIPHER
    printf("%s[DEBUG]%s %s\n", YELLOW, RESET, b64_private_key);
    printf("%s[DEBUG]%s Private key file length (b64): %zu\n", YELLOW, RESET,
           char_count);
    printf("%s[DEBUG]%s Private key real length (binary): %zu\n", YELLOW, RESET,
           real_size);
#endif

    // Base64 decode b64_private_key and push data into private_key
    if (openssl_base64d_wrapper(b64_private_key, private_key, file_length) ==
        -1) {
        free(private_key);
        private_key = NULL;
        goto cleanup;
    }

cleanup:
    if (private_ptr) fclose(private_ptr);
    if (b64_private_key) free(b64_private_key);
    return private_key;
}

/* Get size of binary based on base64. Examples:
        bGlnaHQgdw== -> light w 12 -> 7 = 12 / 4 * 3 - 2
        bGlnaHQgd28= -> light wo 12 -> 8 = 12 / 4 * 3 - 1
        bGlnaHQgd29y -> light wor 12 -> 9 = 12 / 4 * 3
*/
size_t get_binary_size_from_b64(char* b64, size_t b64_len) {
    size_t size = b64_len / 4 * 3;
    if (b64[b64_len - 1] == '=') size--;
    if (b64[b64_len - 2] == '=') size--;
    return size;
}

// Run OTP in decipher mode.
void run_decipher_otp(Filenames* filenames) {
    Ciphertext* ci;
    char* private_key = NULL;
    ci = init_ciphertext_struct(filenames->ciphertext);
    if (ci == NULL) return;
#if DEBUG_DECIPHER
    printf("%s[DEBUG]%s Ciphertext file length: %zu\n", YELLOW, RESET,
           ci->file_length);
#endif
    private_key = get_private_key(filenames->key, ci->file_length);
    if (private_key == NULL) goto cleanup;
    if (decipher_ciphertext(ci, private_key) == -1) goto cleanup;
cleanup:
    if (ci) free(ci);
    if (private_key) free(private_key);
}
