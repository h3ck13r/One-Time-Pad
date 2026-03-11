#include "input.h"

#include "cipher.h"
#include "decipher.h"

/*
        Parse arguments that are passed to a programm. Populate
        filenames and flags structures with arguments
*/
void parse_args(int argc, char* argv[]) {
    int opt = 0;
    Flags flags = {0};
    Filenames filenames = {0};
    const char* optstring = "hcdkg:q:w:";
    while ((opt = getopt(argc, argv, optstring)) != -1) {
        switch (opt) {
            case 'h':
                print_help();
                exit(EXIT_SUCCESS);
            case 'c':
                flags.c = 1;
                break;
            case 'd':
                flags.d = 1;
                break;
            case 'k':
                flags.k = 1;
                break;
            case 'g':
                flags.g = 1;
                filenames.key = optarg;
                break;
            case 'q':
                flags.q = 1;
                filenames.plaintext = optarg;
                break;
            case 'w':
                flags.w = 1;
                filenames.ciphertext = optarg;
                break;
            default:
                print_help();
                exit(EXIT_FAILURE);
        }
    }
    validate_args(&filenames, &flags);
}

void print_help(void) {
    fprintf(stdout,
            "Usage: %s [-c] [-d] [-k] [-g filename] [-q filename] [-w "
            "filename][-h]\n",
            "otp");
    fprintf(
        stdout,
        "\n%sOTP (one time pad)%s is an encryption technique that cannot be "
        "cracked in cryptography.\nYou run it in either cipher or decipher "
        "mode and provide appropriate options/flags.\n\n-c => Run one time pad "
        "in cipher mode. Program writes result into \"cipher.txt\" "
        "file.\n-d => Run one "
        "time pad in decipher mode. Program writes result into "
        "\"plain.txt\" file.\n-k => "
        "%s(Cipher mode)%s Generate a secret key. It is recommended to always "
        "use this option since it uses CSPRNG (a cryptographically secure "
        "pseudorandom number generator). After generating the key, the "
        "program will write it to \"private_key.txt\" file.\n-g => %s(Cipher "
        "& "
        "Decipher modes)%s Provide a file with secret key to use for "
        "cipher/decipher.\nNote, that it is your responsibility to make it "
        "random and valid for cipher operations. The program expects key to be "
        "base64 encoded.\n-q => %s(Cipher "
        "mode)%s Provide a file with plaintext to cipher via OTP. You SHOULD "
        "use this option when running in cipher mode.\n-w => "
        "%s(Decipher mode)%s Provide a file with ciphertext to decipher via "
        "OTP. You SHOULD use this option when running in decipher mode.\n-h => "
        "Help menu to see this message.\n\n%sExamples%s:\n\n./otp -c -k -q "
        "./txt/plain.txt => Run OTP in cipher mode, generate a random private "
        "key for ciphering.\n./otp -c -g ./private_key.txt -q ./txt/plain.txt "
        "=> Run OTP in cipher mode, use provided private key for "
        "ciphering.\n./otp -d -g ./private_key.txt -w ./cipher.txt => Run "
        "OTP in decipher mode, use provided private key for deciphering.\n",
        BLUE, RESET, BLUE, RESET, BLUE, RESET, BLUE, RESET, BLUE, RESET, BLUE,
        RESET);
}

// Flag validation logic is located here. We prioritize cipher mode
void validate_args(Filenames* filenames, Flags* flags) {
    printf("%s[+]%s Processing arguments...\n", BLUE, RESET);
#if DEBUG_INPUT
    printf("%s[DEBUG]%s Flags: c=>%d d=>%d k=>%d g=>%d q=>%d w=>%d\n", YELLOW,
           RESET, flags->c, flags->d, flags->k, flags->g, flags->q, flags->w);
    printf("%s[DEBUG]%s Filenames: ciphertext=>%s plaintext=>%s key=>%s\n",
           YELLOW, RESET, filenames->ciphertext, filenames->plaintext,
           filenames->key);
#endif
    if (flags->c == 1) {
        // If we are not in decipher mode yet, then enter cipher mode
        flags->d = 0;
        flags->w = 0;
        filenames->ciphertext = NULL;
        // Generate key option has more priority
        if (flags->k == 1) {
            flags->g = 0;
            filenames->key = NULL;
        }
        if (flags->k != 1 && flags->g != 1) {
            fprintf(stderr,
                    "%s[!]%s Pass -k flag (generate secret key) or -g flag "
                    "(secret key filename) in cipher mode!\n",
                    RED, RESET);
            return;
        }
        if (flags->q != 1) {
            fprintf(
                stderr,
                "%s[!]%s Pass -q flag (plaintext filename) in cipher mode!\n",
                RED, RESET);
            return;
        }
        run_cipher_otp(filenames, flags);
    } else if (flags->d == 1) {
        // If we are not in cipher mode yet, then enter decipher mode
        flags->c = 0;
        flags->k = 0;
        flags->q = 0;
        filenames->plaintext = NULL;
        if (flags->g != 1) {
            fprintf(stderr,
                    "%s[!]%s Pass -g flag (secret key filename) in decipher "
                    "mode!\n",
                    RED, RESET);
            return;
        }
        if (flags->w != 1) {
            fprintf(stderr,
                    "%s[!]%s Pass -w flag (ciphertext filename) in decipher "
                    "mode!\n",
                    RED, RESET);
            return;
        }
        run_decipher_otp(filenames);
    }
}
