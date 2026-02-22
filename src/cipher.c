#include "cipher.h"

// Calculate length of a plaintext file
size_t calculate_plaintext_length(char* plaintext) {
    char c;
    FILE* plain_ptr = NULL;
    size_t file_length = 0;
    plain_ptr = fopen(plaintext, "r");
    if (plain_ptr == NULL) {
        fprintf(stderr, "%s[!]%s Failed to open plaintext file!", RED, RESET);
        exit(EXIT_FAILURE);
    }
    // get characters count while we fit into a reasonable file buffer (around
    // 8KB)
    while ((c = fgetc(plain_ptr)) != EOF && file_length < BUFSIZ) {
        file_length++;
    }
    fclose(plain_ptr);
    return file_length;
}

/*
	Cipher plaintext with a private key. Write ciphertext to a file (ciphertext.txt).
	Base64 encode all binary data for easy transfer
*/ 
void cipher_plaintext(char* plaintext, char* private_key, size_t file_length) {
	FILE* out_ptr = NULL;
	char ciphertext[file_length];
	out_ptr = fopen("ciphertext.txt", "w");
	if (out_ptr == NULL) {
		fprintf(stderr, "%s[!]%s Failed to write result to ciphertext.txt!", RED, RESET);
		free(private_key);
		exit(EXIT_FAILURE);
	}
	for (size_t i = 0; i < file_length; i++) {
		ciphertext[i] = plaintext[i] ^ private_key[i];
	}
#if DEBUG_CIPHER
	printf("%s[DEBUG]%s Ciphertext string: %s\n", YELLOW, RESET, ciphertext);
#endif
}

/*
	Use a cryptographically secure pseudorandom number generator (CSPRNG)
	to generate a private key. In UNIX it will be /dev/urandom character
	special file
*/
char* generate_private_key(size_t file_length) {
    char c;
    FILE* rand_ptr = NULL;
    size_t bytes_read = 0;
    char* private_key = (char*)malloc(sizeof(char) * file_length + 1);
    if (private_key == NULL) {
        fprintf(stderr, "%s[!]%s Failed to allocate memory for private key!",
                RED, RESET);
        exit(EXIT_FAILURE);
    }
    rand_ptr = fopen(URANDOM_FILE, "rb");
    if (rand_ptr == NULL) {
        fprintf(stderr, "%s[!]%s Failed to open %s file!", RED, RESET,
                URANDOM_FILE);
        free(private_key);
        exit(EXIT_FAILURE);
    }
    // read enough bytes to use as a private key
    while (bytes_read < file_length) {
        c = fgetc(rand_ptr);
        private_key[bytes_read] = c;
        bytes_read++;
    }
    // do not forget to correctly end the string
    private_key[bytes_read] = '\0';
#if DEBUG_CIPHER
    printf("%s[DEBUG]%s Bytes read from %s: %zu\n", YELLOW, RESET, URANDOM_FILE,
           bytes_read);
    printf("%s[DEBUG]%s Private key string: %s\n", YELLOW, RESET, private_key);
#endif
    fclose(rand_ptr);
    return private_key;
}

/*
        Write private key to a file (private_key.txt). Base64
        encode all binary data for easy transfer
*/
void save_private_key(char* private_key) {
    FILE* key_ptr = NULL;
    key_ptr = fopen("private_key.txt", "w");
    if (key_ptr == NULL) {
        fprintf(stderr,
                "%s[!]%s Failed to write private key to private_key.txt!", RED,
                RESET);
        free(private_key);
        exit(EXIT_FAILURE);
    }

	// base64 encode binary key data and write it to a file
	BIO *bio, *b64;
	b64 = BIO_new(BIO_f_base64());
	bio = BIO_new_fp(key_ptr, BIO_CLOSE);
	BIO_push(b64, bio);
	BIO_write(b64, private_key, strlen(private_key));
	BIO_flush(b64);
	BIO_free_all(bio);
}

// Run OTP in cipher mode.
void run_cipher_otp(Filenames* filenames, Flags* flags) {
    char* private_key = NULL;
    size_t file_length = 0;
    file_length = calculate_plaintext_length(filenames->plaintext);
#if DEBUG_CIPHER
    printf("%s[DEBUG]%s Plaintext file length: %zu\n", YELLOW, RESET,
           file_length);
#endif
    if (flags->k == 1) {
        private_key = generate_private_key(file_length);
        save_private_key(private_key);
		cipher_plaintext(filenames->plaintext, private_key, file_length);
        free(private_key);
    }
}
