#ifndef KI_RTC_DTLS_ADAPTER_H
#define KI_RTC_DTLS_ADAPTER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ki_rtc_dtls_identity;
struct ki_rtc_dtls_connection;

struct ki_rtc_dtls_negotiated {
  uint16_t protocol_version;
  uint16_t named_group;
  uint16_t srtp_profile;
  uint16_t cipher_suite;
  uint8_t client_certificate_sha256[32];
  uint8_t server_certificate_sha256[32];
};

int ki_rtc_dtls_identity_new(const uint8_t *const *certificates,
                            const size_t *certificate_lengths, size_t count,
                            const uint8_t *private_key, size_t private_key_length,
                            struct ki_rtc_dtls_identity **output);
void ki_rtc_dtls_identity_free(struct ki_rtc_dtls_identity *identity);
int ki_rtc_dtls_new(const struct ki_rtc_dtls_identity *identity, int is_server,
                   const uint8_t expected_peer_sha256[32], uint64_t now_micros,
                   struct ki_rtc_dtls_connection **output);
void ki_rtc_dtls_free(struct ki_rtc_dtls_connection *connection);
int ki_rtc_dtls_receive(struct ki_rtc_dtls_connection *connection,
                       const uint8_t *datagram, size_t length, uint64_t now_micros);
int ki_rtc_dtls_write(struct ki_rtc_dtls_connection *connection,
                     const uint8_t *plaintext, size_t length, uint64_t now_micros);
size_t ki_rtc_dtls_pop_datagram(struct ki_rtc_dtls_connection *connection,
                              uint8_t *output, size_t capacity);
size_t ki_rtc_dtls_pop_application(struct ki_rtc_dtls_connection *connection,
                                 uint8_t *output, size_t capacity);
int ki_rtc_dtls_timeout(struct ki_rtc_dtls_connection *connection,
                       uint64_t now_micros);
int ki_rtc_dtls_timeout_delay(const struct ki_rtc_dtls_connection *connection,
                             uint64_t *delay_micros);
int ki_rtc_dtls_negotiated(const struct ki_rtc_dtls_connection *connection,
                           struct ki_rtc_dtls_negotiated *output);
int ki_rtc_dtls_is_closed(const struct ki_rtc_dtls_connection *connection);
int ki_rtc_dtls_export(const struct ki_rtc_dtls_connection *connection,
                      const uint8_t *label, size_t label_length,
                      const uint8_t *context, size_t context_length,
                      uint8_t *output, size_t output_length);
int ki_rtc_dtls_close(struct ki_rtc_dtls_connection *connection,
                     uint64_t now_micros);

#ifdef __cplusplus
}
#endif

#endif
