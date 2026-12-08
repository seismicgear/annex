// Browser binding of the same admitted, symbol-prefixed native RTC provider.
// Only a volatile transport certificate is exported. Private keys never cross
// the WASM boundary; possession is bound to its fingerprint by the peer proof.
#include "dtls_adapter.h"
#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

#if !defined(OPENSSL_IS_BORINGSSL) || !defined(BORINGSSL_PREFIX)
#error "Annex browser DTLS requires the admitted namespaced BoringSSL provider"
#endif

struct AnnexBrowserIdentity {
  ki_rtc_dtls_identity *native = nullptr;
  std::vector<uint8_t> certificate;
  ~AnnexBrowserIdentity() { if (native) ki_rtc_dtls_identity_free(native); }
};

extern "C" AnnexBrowserIdentity *annex_browser_identity_new() {
  try {
    bssl::UniquePtr<EVP_PKEY_CTX> context(EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
    EVP_PKEY *raw = nullptr;
    if (!context || EVP_PKEY_keygen_init(context.get()) != 1 || EVP_PKEY_keygen(context.get(), &raw) != 1) return nullptr;
    bssl::UniquePtr<EVP_PKEY> key(raw);
    bssl::UniquePtr<X509> certificate(X509_new());
    bssl::UniquePtr<X509_NAME> name(X509_NAME_new());
    uint8_t serial_bytes[16];
    if (!certificate || !name || RAND_bytes(serial_bytes, sizeof(serial_bytes)) != 1) return nullptr;
    serial_bytes[0] &= 0x7f;
    bssl::UniquePtr<BIGNUM> serial(BN_bin2bn(serial_bytes, sizeof(serial_bytes), nullptr));
    bssl::UniquePtr<ASN1_INTEGER> number(serial ? BN_to_ASN1_INTEGER(serial.get(), nullptr) : nullptr);
    const uint8_t common_name[] = "Annex volatile browser transport";
    if (!number || X509_set_version(certificate.get(), 2) != 1 ||
        X509_set_serialNumber(certificate.get(), number.get()) != 1 ||
        X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC, common_name, -1, -1, 0) != 1 ||
        X509_set_subject_name(certificate.get(), name.get()) != 1 ||
        X509_set_issuer_name(certificate.get(), name.get()) != 1 ||
        X509_set_pubkey(certificate.get(), key.get()) != 1 ||
        !X509_gmtime_adj(X509_getm_notBefore(certificate.get()), 0) ||
        !X509_gmtime_adj(X509_getm_notAfter(certificate.get()), 86400) ||
        X509_sign(certificate.get(), key.get(), nullptr) <= 0) return nullptr;
    const int length = i2d_X509(certificate.get(), nullptr);
    if (length <= 0 || length > 65536) return nullptr;
    auto result = std::make_unique<AnnexBrowserIdentity>();
    result->certificate.resize(static_cast<size_t>(length));
    uint8_t *output = result->certificate.data();
    if (i2d_X509(certificate.get(), &output) != length) return nullptr;
    bssl::ScopedCBB builder;
    uint8_t *private_der = nullptr; size_t private_length = 0;
    if (!CBB_init(builder.get(), 256) || !EVP_marshal_private_key(builder.get(), key.get()) ||
        !CBB_finish(builder.get(), &private_der, &private_length)) return nullptr;
    const uint8_t *certificates[] = {result->certificate.data()};
    const size_t lengths[] = {result->certificate.size()};
    const int status = ki_rtc_dtls_identity_new(certificates, lengths, 1, private_der, private_length, &result->native);
    OPENSSL_cleanse(private_der, private_length); OPENSSL_free(private_der);
    if (status != 0 || !result->native) return nullptr;
    return result.release();
  } catch (...) { return nullptr; }
}
extern "C" void annex_browser_identity_free(AnnexBrowserIdentity *identity) { delete identity; }
extern "C" size_t annex_browser_certificate(const AnnexBrowserIdentity *identity, uint8_t *output, size_t capacity) {
  if (!identity) return 0;
  if (!output && capacity == 0) return identity->certificate.size();
  if (!output || capacity < identity->certificate.size()) return 0;
  std::memcpy(output, identity->certificate.data(), identity->certificate.size()); return identity->certificate.size();
}
extern "C" ki_rtc_dtls_connection *annex_browser_connect(const AnnexBrowserIdentity *identity, int server,
    const uint8_t peer_sha256[32], uint64_t now_micros) {
  if (!identity || !peer_sha256 || (server != 0 && server != 1)) return nullptr;
  ki_rtc_dtls_connection *connection = nullptr;
  if (ki_rtc_dtls_new(identity->native, server, peer_sha256, now_micros, &connection) != 0) return nullptr;
  return connection;
}
