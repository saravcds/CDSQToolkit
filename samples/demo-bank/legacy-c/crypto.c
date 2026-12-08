#include <openssl/rsa.h>
#include <openssl/evp.h>

void legacy(void) {
    RSA *r = RSA_new();
    BIGNUM *e = BN_new();
    RSA_generate_key_ex(r, 2048, e, NULL);
    const EVP_MD *md = EVP_sha1();
    const EVP_CIPHER *c = EVP_rc4();
    const EVP_CIPHER *g = EVP_aes_256_gcm();
}
