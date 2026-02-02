#include "otp.h"

/*
	Parse arguments that are passed to a programm. Then pass
	those args into validate_args function.
*/
void parse_args(int argc, char* argv[]) {
	int opt = 0;
	Flags* flags = (Flags*)malloc(sizeof(Flags) * 1);
	if (flags == NULL)
		exit(EXIT_FAILURE);
	Filenames* filenames = (Filenames*)malloc(sizeof(Filenames) * 1);
	if (filenames == NULL) {
		free(flags);
		exit(EXIT_FAILURE);
	}
	const char* optstring = "hcdkg:q:w:";
	while ((opt = getopt(argc, argv, optstring)) != -1) {
		switch (opt) {
			case 'h':
				print_help();
				free(flags);
				free(filenames);
				exit(EXIT_SUCCESS);
			case 'c':
				// If we are not in decipher mode yet, then enter cipher mode
				if (flags->d != 1) {
#ifdef DEBUG
					printf("Ciphertext option\n");
#endif
					flags->c = 1;
				}
				break;
			case 'd':
				// If we are not in cipher mode yet, then enter decipher mode
				if (flags->c != 1) {
#ifdef DEBUG
					printf("Deciphertext option\n");
#endif
					flags->d = 1;
				}
				break;
			case 'k':
				// If we generate secret key in cipher mode
				if (flags->c == 1 && flags->g != 1) {
#ifdef DEBUG
					printf("Generate key option\n");
#endif
					flags->k = 1;
				}
				break;
			case 'g':
				// If we take secret key from file in cipher mode
				// Or if we are in decipher mode
				if ((flags->c == 1 && flags->k != 1) || (flags->d == 1)) {
#ifdef DEBUG
					printf("Secret key filename option\n");
#endif
					flags->g = 1;
					filenames->key_filename = optarg;
				}
				break;
			case 'q':
				// If we are in cipher mode
				if (flags->c == 1) {
#ifdef DEBUG
					printf("Plaintext filename option\n");
#endif
					flags->q = 1;
					filenames->text_filename = optarg;
				}
				break;
			case 'w':
				// If we are in decipher mode
				if (flags->d == 1) {
#ifdef DEBUG
					printf("Ciphertext filename option\n");
#endif
					flags->w = 1;
					filenames->text_filename = optarg;
				}
				break;
			default:
				print_help();
				free(flags);
				free(filenames);
				exit(EXIT_FAILURE);
		}
	}
	validate_args(filenames, flags);
}

void validate_args(Filenames* filenames, Flags* flags) {
	if (flags->c == 1 && (flags->k != 1 && flags->g != 1)) {
		fprintf(stderr, "%s[!]%s Pass -k (generate secret key) or -g (secret key filaname) flag in cipher mode!\n", RED, RESET);
		free(flags);
		free(filenames);
		exit(EXIT_FAILURE);
	}
	if (flags->d == 1 && flags->g != 1) {
		fprintf(stderr, "%s[!]%s Pass -g flag (secret key filename) in decipher mode!\n", RED, RESET);
		free(flags);
		free(filenames);
		exit(EXIT_FAILURE);
	}
	if (flags->c == 1 && flags->q != 1) {
		fprintf(stderr, "%s[!]%s Pass -q flag (plaintext filename) in cipher mode!\n", RED, RESET);
		free(flags);
		free(filenames);
		exit(EXIT_FAILURE);
	}
	if (flags->d == 1 && flags->w != 1) {
		fprintf(stderr, "%s[!]%s Pass -w flag (ciphertext filename) in decipher mode!\n", RED, RESET);
		free(flags);
		free(filenames);
		exit(EXIT_FAILURE);
	}
	// free(flags);
	// free(filenames);
}

void print_help(void) {
	fprintf(stderr, "Usage: %s [-c] [-d] [-k] [-g filename] [-q filename] [-w filename][-h]\n", "otp");
	fprintf(stderr, "\n%sOTP (one time pad)%s is an encryption technique that cannot be cracked in cryptography.\nYou run it in either cipher or decipher mode and provide appropriate options/flags.\n\n-c => Run one time pad in cipher mode.\n-d => Run one time pad in decipher mode.\n-k => %s(Cipher mode)%s Generate a secret key. It is recommended to always use this option since it uses CSPRNG (a cryptographically secure pseudorandom number generator). After generating the key, the programm will write it to \"private.key\" file.\n-g => %s(Cipher & Decipher modes)%s Provide a file with secret key to use for cipher/decipher.\nNote, that it is your responsibility to make it random and valid for cipher/decipher operations.\n-q => %s(Cipher mode)%s Provide a file with plaintext to cipher via OTP. You can either use -k flag or provide your own secret key with -g option.\n-w => %s(Decipher mode)%s Provide a file with ciphertext to decipher via OTP. You SHOULD use this option when running in decipher mode.\n-h => Help menu to see this message.\n", BLUE, RESET, BLUE, RESET, BLUE, RESET, BLUE, RESET, BLUE, RESET);
}
