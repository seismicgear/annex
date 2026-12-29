#include "dtls_adapter.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#else
#include <sys/time.h>
#endif

#include <openssl/bio.h>
#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/mem.h>
#include <openssl/pool.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#if !defined(OPENSSL_IS_BORINGSSL) || !defined(BORINGSSL_PREFIX)
#error "rtc native DTLS requires the namespaced admitted BoringSSL provider"
#endif

#include <algorithm>
#include <array>
#include <cstring>
#include <deque>
#include <limits>
#include <memory>
#include <new>
#include <utility>
#include <vector>

namespace {
constexpr size_t kMaxDatagram = 18432;
constexpr size_t kMaxQueue = 64;
constexpr size_t kMaxApplicationBytes = 262144;
constexpr size_t kMaxApplicationDatagram = 1100;
constexpr size_t kMaxCertificateBytes = 65536;
constexpr size_t kMaxKeyBytes = 16384;
constexpr size_t kMaxHandshakeBytes = 524288;
constexpr size_t kMaxHandshakeDatagrams = 512;
constexpr unsigned kMtu = 1200;
constexpr unsigned kMaxSteps = 32;
constexpr uint64_t kHandshakeMicros = 30000000;
constexpr uint64_t kMaximumLifetimeMicros = 86400000000;

enum Status {
  kOk = 0,
  kInvalidConfiguration = 1,
  kUnsupportedProvider = 2,
  kInvalidCertificate = 3,
  kPeerFingerprint = 4,
  kDowngrade = 5,
  kResourceLimit = 6,
  kHandshake = 7,
  kClosed = 8,
};

using Bytes = std::vector<uint8_t>;
using Queue = std::deque<Bytes>;

thread_local uint64_t current_clock_micros = 0;

struct ClockScope {
  uint64_t previous;
  explicit ClockScope(uint64_t value) : previous(current_clock_micros) {
    current_clock_micros = value;
  }
  ~ClockScope() { current_clock_micros = previous; }
};

void current_time(const SSL *, timeval *output) {
  // The engine supplies monotonic time. This context has no session cache,
  // resumption, tickets, or PKI wall-clock verifier.
  output->tv_sec = static_cast<decltype(output->tv_sec)>(1 + current_clock_micros / 1000000);
  output->tv_usec = static_cast<decltype(output->tv_usec)>(current_clock_micros % 1000000);
}

bool nonzero(const uint8_t *bytes, size_t length) {
  uint8_t aggregate = 0;
  for (size_t index = 0; index < length; ++index) aggregate |= bytes[index];
  return aggregate != 0;
}

void clear_sensitive(Queue &queue) {
  for (auto &bytes : queue) OPENSSL_cleanse(bytes.data(), bytes.size());
  queue.clear();
}
}  // namespace

struct ki_rtc_dtls_identity {
  bssl::UniquePtr<SSL_CREDENTIAL> credential;
  std::array<uint8_t, 32> fingerprint{};
};

struct DatagramIo {
  ki_rtc_dtls_connection *owner;
  bool input;
};

struct ki_rtc_dtls_connection {
  bssl::UniquePtr<SSL_CTX> context;
  bssl::UniquePtr<SSL> ssl;
  DatagramIo input_io{this, true};
  DatagramIo output_io{this, false};
  Queue incoming;
  Queue outgoing;
  Queue application;
  Queue pending_writes;
  size_t application_bytes = 0;
  size_t pending_write_bytes = 0;
  size_t handshake_input_bytes = 0;
  size_t handshake_datagrams = 0;
  uint64_t now_micros = 0;
  uint64_t started_micros = 0;
  int error = kOk;
  bool is_server = false;
  bool fingerprint_verified = false;
  bool complete = false;
  bool closed = false;
  bool peer_closed = false;
  bool read_needs_write = false;
  bool work_pending = false;
  std::array<uint8_t, 32> expected_peer{};
  std::array<uint8_t, 32> local_fingerprint{};
  std::array<uint8_t, 32> peer_fingerprint{};
  struct ki_rtc_dtls_negotiated selected{};

  ~ki_rtc_dtls_connection() {
    ClockScope clock(now_micros);
    ssl.reset();
    context.reset();
    clear_sensitive(application);
    clear_sensitive(pending_writes);
  }
};

namespace {
int abort_connection(ki_rtc_dtls_connection &state, int error) {
  ClockScope clock(state.now_micros);
  if (state.error == kOk) state.error = error;
  state.closed = true;
  state.peer_closed = false;
  state.read_needs_write = false;
  state.work_pending = false;
  state.incoming.clear();
  state.outgoing.clear();
  clear_sensitive(state.application);
  clear_sensitive(state.pending_writes);
  state.application_bytes = 0;
  state.pending_write_bytes = 0;
  state.complete = false;
  state.selected = {};
  state.ssl.reset();
  state.context.reset();
  return state.error;
}

int update_time(ki_rtc_dtls_connection &state, uint64_t now) {
  if (now < state.now_micros || now < state.started_micros
      || now - state.started_micros >= kMaximumLifetimeMicros) {
    return abort_connection(state, kInvalidConfiguration);
  }
  state.now_micros = now;
  if (!state.complete && now - state.started_micros >= kHandshakeMicros) {
    return abort_connection(state, kHandshake);
  }
  return kOk;
}

int bio_create(BIO *bio) {
  BIO_set_data(bio, nullptr);
  BIO_set_init(bio, 1);
  return 1;
}

int bio_destroy(BIO *bio) {
  BIO_set_data(bio, nullptr);
  return 1;
}

int bio_read(BIO *bio, char *output, int capacity) {
  BIO_clear_retry_flags(bio);
  auto *io = static_cast<DatagramIo *>(BIO_get_data(bio));
  if (io == nullptr || !io->input || output == nullptr || capacity <= 0) return -1;
  auto &state = *io->owner;
  if (state.error != kOk) return -1;
  if (state.incoming.empty()) {
    if (state.closed) return 0;
    BIO_set_retry_read(bio);
    return -1;
  }
  const auto &packet = state.incoming.front();
  if (packet.size() > static_cast<size_t>(capacity)) {
    state.error = kResourceLimit;
    return -1;
  }
  const auto length = packet.size();
  std::memcpy(output, packet.data(), length);
  state.incoming.pop_front();
  return static_cast<int>(length);
}

int bio_write(BIO *bio, const char *input, int length) {
  BIO_clear_retry_flags(bio);
  auto *io = static_cast<DatagramIo *>(BIO_get_data(bio));
  if (io == nullptr || io->input || input == nullptr || length <= 0) return -1;
  auto &state = *io->owner;
  if (state.error != kOk || state.closed) return -1;
  if (static_cast<size_t>(length) > kMtu) {
    state.error = kResourceLimit;
    return -1;
  }
  if (state.outgoing.size() >= kMaxQueue) {
    BIO_set_retry_write(bio);
    return -1;
  }
  try {
    const auto *bytes = reinterpret_cast<const uint8_t *>(input);
    state.outgoing.emplace_back(bytes, bytes + length);
    return length;
  } catch (...) {
    // Never unwind through the provider's callback boundary.
    state.error = kResourceLimit;
    return -1;
  }
}

long bio_control(BIO *bio, int command, long argument, void *) {
  auto *io = static_cast<DatagramIo *>(BIO_get_data(bio));
  if (io == nullptr) return 0;
  auto &state = *io->owner;
  switch (command) {
    case BIO_CTRL_FLUSH:
      return state.error == kOk ? 1 : 0;
    case BIO_CTRL_PENDING:
      return io->input && !state.incoming.empty()
          ? static_cast<long>(state.incoming.front().size()) : 0;
    case BIO_CTRL_WPENDING:
      return !io->input && !state.outgoing.empty()
          ? static_cast<long>(state.outgoing.front().size()) : 0;
    case BIO_CTRL_EOF:
      return state.closed && state.incoming.empty() ? 1 : 0;
    case BIO_CTRL_DGRAM_QUERY_MTU:
    case BIO_CTRL_DGRAM_GET_FALLBACK_MTU:
      return kMtu;
    case BIO_CTRL_DGRAM_SET_MTU:
      return argument == kMtu ? kMtu : 0;
    case BIO_CTRL_DGRAM_MTU_EXCEEDED:
    case BIO_CTRL_GET_CLOSE:
      return 0;
    case BIO_CTRL_SET_CLOSE:
      return 1;
    default:
      return 0;
  }
}

const BIO_METHOD *datagram_method() {
  // BIO_METHOD outlives every connection and is immutable after publication.
  static BIO_METHOD *method = []() -> BIO_METHOD * {
    bssl::UniquePtr<BIO_METHOD> value(BIO_meth_new(BIO_TYPE_DGRAM, "ki rtc datagram"));
    if (!value || BIO_meth_set_create(value.get(), bio_create) != 1
        || BIO_meth_set_destroy(value.get(), bio_destroy) != 1
        || BIO_meth_set_read(value.get(), bio_read) != 1
        || BIO_meth_set_write(value.get(), bio_write) != 1
        || BIO_meth_set_ctrl(value.get(), bio_control) != 1) return nullptr;
    return value.release();
  }();
  return method;
}

ssl_verify_result_t verify_peer(SSL *ssl, uint8_t *alert) {
  auto *io = static_cast<DatagramIo *>(BIO_get_data(SSL_get_rbio(ssl)));
  if (io == nullptr || io->owner == nullptr) {
    *alert = SSL_AD_INTERNAL_ERROR;
    return ssl_verify_invalid;
  }
  auto &state = *io->owner;
  const auto *certificates = SSL_get0_peer_certificates(ssl);
  const size_t count = certificates == nullptr ? 0 : sk_CRYPTO_BUFFER_num(certificates);
  if (count == 0 || count > 8) {
    state.error = kInvalidCertificate;
    *alert = SSL_AD_BAD_CERTIFICATE;
    return ssl_verify_invalid;
  }
  size_t total = 0;
  for (size_t index = 0; index < count; ++index) {
    const auto *certificate = sk_CRYPTO_BUFFER_value(certificates, index);
    const size_t length = CRYPTO_BUFFER_len(certificate);
    if (length == 0 || length > kMaxCertificateBytes || total > kMaxCertificateBytes - length) {
      state.error = kInvalidCertificate;
      *alert = SSL_AD_BAD_CERTIFICATE;
      return ssl_verify_invalid;
    }
    total += length;
  }
  const auto *leaf = sk_CRYPTO_BUFFER_value(certificates, 0);
  SHA256(CRYPTO_BUFFER_data(leaf), CRYPTO_BUFFER_len(leaf), state.peer_fingerprint.data());
  if (CRYPTO_memcmp(state.peer_fingerprint.data(), state.expected_peer.data(), 32) != 0) {
    state.error = kPeerFingerprint;
    *alert = SSL_AD_BAD_CERTIFICATE;
    return ssl_verify_invalid;
  }
  state.fingerprint_verified = true;
  return ssl_verify_ok;
}

bool floor_is_current(const ki_rtc_dtls_connection &state) {
  if (!state.ssl || !state.fingerprint_verified || SSL_is_init_finished(state.ssl.get()) != 1
      || SSL_version(state.ssl.get()) != DTLS1_3_VERSION
      || SSL_get_group_id(state.ssl.get()) != SSL_GROUP_X25519_MLKEM768
      || SSL_session_reused(state.ssl.get()) != 0
      || SSL_in_early_data(state.ssl.get()) != 0
      || SSL_early_data_accepted(state.ssl.get()) != 0) return false;
  const auto *cipher = SSL_get_current_cipher(state.ssl.get());
  const auto *srtp = SSL_get_selected_srtp_profile(state.ssl.get());
  return cipher != nullptr && SSL_CIPHER_get_protocol_id(cipher) == SSL_CIPHER_AES_256_GCM_SHA384
      && srtp != nullptr && srtp->id == SRTP_AEAD_AES_256_GCM;
}

int finish_handshake(ki_rtc_dtls_connection &state) {
  if (!floor_is_current(state)) return abort_connection(state, kDowngrade);
  state.selected.protocol_version = static_cast<uint16_t>(SSL_version(state.ssl.get()));
  state.selected.named_group = SSL_get_group_id(state.ssl.get());
  state.selected.cipher_suite = SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(state.ssl.get()));
  state.selected.srtp_profile = static_cast<uint16_t>(SSL_get_selected_srtp_profile(state.ssl.get())->id);
  const auto &client = state.is_server ? state.peer_fingerprint : state.local_fingerprint;
  const auto &server = state.is_server ? state.local_fingerprint : state.peer_fingerprint;
  std::memcpy(state.selected.client_certificate_sha256, client.data(), client.size());
  std::memcpy(state.selected.server_certificate_sha256, server.data(), server.size());
  state.complete = true;
  return kOk;
}

int blocked_or_failed(ki_rtc_dtls_connection &state, int result, bool reading = false) {
  if (state.error != kOk) return abort_connection(state, state.error);
  const int error = SSL_get_error(state.ssl.get(), result);
  if (reading) state.read_needs_write = error == SSL_ERROR_WANT_WRITE;
  if (reading && error == SSL_ERROR_WANT_READ && !state.pending_writes.empty()) {
    state.work_pending = true;
  }
  if (error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE) return kOk;
  if (error == SSL_ERROR_ZERO_RETURN) {
    state.closed = true;
    state.peer_closed = true;
    state.read_needs_write = false;
    state.work_pending = false;
    state.incoming.clear();
    state.outgoing.clear();
    clear_sensitive(state.pending_writes);
    state.pending_write_bytes = 0;
    return kOk;
  }
  return abort_connection(state, kHandshake);
}

int pump(ki_rtc_dtls_connection &state) {
  if (state.error != kOk) return abort_connection(state, state.error);
  if (state.closed || !state.ssl) return kClosed;
  ClockScope clock(state.now_micros);
  state.work_pending = false;
  for (unsigned step = 0; step < kMaxSteps; ++step) {
    if (!state.complete) {
      ERR_clear_error();
      const int result = SSL_do_handshake(state.ssl.get());
      if (result != 1) return blocked_or_failed(state, result);
      if (finish_handshake(state) != kOk) return state.error;
      continue;
    }
    if (!floor_is_current(state)) return abort_connection(state, kDowngrade);
    if (!state.read_needs_write && !state.pending_writes.empty()) {
      const auto &plaintext = state.pending_writes.front();
      ERR_clear_error();
      const int result = SSL_write(state.ssl.get(), plaintext.data(), static_cast<int>(plaintext.size()));
      if (result <= 0) return blocked_or_failed(state, result);
      if (static_cast<size_t>(result) != plaintext.size()) return abort_connection(state, kHandshake);
      state.pending_write_bytes -= plaintext.size();
      OPENSSL_cleanse(state.pending_writes.front().data(), state.pending_writes.front().size());
      state.pending_writes.pop_front();
      continue;
    }
    if (state.application.size() >= kMaxQueue
        || state.application_bytes > kMaxApplicationBytes - kMaxApplicationDatagram) return kOk;
    std::array<uint8_t, 16384> plaintext{};
    ERR_clear_error();
    const int result = SSL_read(state.ssl.get(), plaintext.data(), static_cast<int>(plaintext.size()));
    if (result <= 0) {
      OPENSSL_cleanse(plaintext.data(), plaintext.size());
      return blocked_or_failed(state, result, true);
    }
    state.read_needs_write = false;
    if (static_cast<size_t>(result) > kMaxApplicationDatagram) {
      OPENSSL_cleanse(plaintext.data(), plaintext.size());
      return abort_connection(state, kResourceLimit);
    }
    try {
      state.application.emplace_back(plaintext.data(), plaintext.data() + result);
    } catch (...) {
      OPENSSL_cleanse(plaintext.data(), plaintext.size());
      return abort_connection(state, kResourceLimit);
    }
    state.application_bytes += static_cast<size_t>(result);
    OPENSSL_cleanse(plaintext.data(), plaintext.size());
  }
  state.work_pending = true;
  return kOk;
}

template <typename Function>
int guarded(ki_rtc_dtls_connection *state, Function &&function) {
  if (state == nullptr) return kInvalidConfiguration;
  try {
    return function(*state);
  } catch (const std::bad_alloc &) {
    return abort_connection(*state, kResourceLimit);
  } catch (...) {
    return abort_connection(*state, kHandshake);
  }
}
}  // namespace

extern "C" int ki_rtc_dtls_identity_new(const uint8_t *const *certificates,
                                        const size_t *lengths, size_t count,
                                        const uint8_t *private_key, size_t key_length,
                                        ki_rtc_dtls_identity **output) {
  if (output == nullptr) return kInvalidConfiguration;
  *output = nullptr;
  if (certificates == nullptr || lengths == nullptr || count == 0 || count > 8
      || private_key == nullptr || key_length == 0 || key_length > kMaxKeyBytes) return kInvalidCertificate;
  try {
    auto identity = std::make_unique<ki_rtc_dtls_identity>();
    identity->credential.reset(SSL_CREDENTIAL_new_x509());
    if (!identity->credential) return kUnsupportedProvider;
    std::vector<bssl::UniquePtr<CRYPTO_BUFFER>> owned;
    std::vector<CRYPTO_BUFFER *> chain;
    owned.reserve(count);
    chain.reserve(count);
    size_t total = 0;
    for (size_t index = 0; index < count; ++index) {
      if (certificates[index] == nullptr || lengths[index] == 0 || lengths[index] > kMaxCertificateBytes
          || total > kMaxCertificateBytes - lengths[index]) return kInvalidCertificate;
      total += lengths[index];
      owned.emplace_back(CRYPTO_BUFFER_new(certificates[index], lengths[index], nullptr));
      if (!owned.back()) return kResourceLimit;
      chain.push_back(owned.back().get());
    }
    CBS key_bytes;
    CBS_init(&key_bytes, private_key, key_length);
    bssl::UniquePtr<EVP_PKEY> key(EVP_parse_private_key(&key_bytes));
    const uint8_t *certificate_cursor = certificates[0];
    bssl::UniquePtr<X509> leaf(d2i_X509(nullptr, &certificate_cursor, static_cast<long>(lengths[0])));
    if (!key || CBS_len(&key_bytes) != 0 || !leaf || certificate_cursor != certificates[0] + lengths[0]
        || X509_check_private_key(leaf.get(), key.get()) != 1
        || SSL_CREDENTIAL_set1_cert_chain(identity->credential.get(), chain.data(), count) != 1
        || SSL_CREDENTIAL_set1_private_key(identity->credential.get(), key.get()) != 1
        || SSL_CREDENTIAL_is_complete(identity->credential.get()) != 1) return kInvalidCertificate;
    SHA256(certificates[0], lengths[0], identity->fingerprint.data());
    *output = identity.release();
    return kOk;
  } catch (const std::bad_alloc &) {
    return kResourceLimit;
  } catch (...) {
    return kInvalidCertificate;
  }
}

extern "C" void ki_rtc_dtls_identity_free(ki_rtc_dtls_identity *identity) { delete identity; }

extern "C" int ki_rtc_dtls_new(const ki_rtc_dtls_identity *identity, int is_server,
                               const uint8_t expected_peer[32], uint64_t now,
                               ki_rtc_dtls_connection **output) {
  if (output == nullptr) return kInvalidConfiguration;
  *output = nullptr;
  if (identity == nullptr || expected_peer == nullptr || !nonzero(expected_peer, 32)
      || (is_server != 0 && is_server != 1) || now > kMaximumLifetimeMicros) return kInvalidConfiguration;
  try {
    auto state = std::make_unique<ki_rtc_dtls_connection>();
    state->is_server = is_server != 0;
    state->now_micros = now;
    state->started_micros = now;
    state->local_fingerprint = identity->fingerprint;
    std::memcpy(state->expected_peer.data(), expected_peer, 32);
    ClockScope clock(now);
    ERR_clear_error();
    state->context.reset(SSL_CTX_new(DTLS_with_buffers_method()));
    if (!state->context) return kUnsupportedProvider;
    const uint16_t groups[] = {SSL_GROUP_X25519_MLKEM768};
    const uint16_t ciphers[] = {SSL_CIPHER_AES_256_GCM_SHA384};
    if (SSL_CTX_set_min_proto_version(state->context.get(), DTLS1_3_VERSION) != 1
        || SSL_CTX_set_max_proto_version(state->context.get(), DTLS1_3_VERSION) != 1
        || SSL_CTX_set1_group_ids(state->context.get(), groups, 1) != 1
        || SSL_CTX_set1_tls13_ciphers(state->context.get(), ciphers, nullptr, 1) != 1
        || SSL_CTX_set_srtp_profiles(state->context.get(), "SRTP_AEAD_AES_256_GCM") != 1
        || SSL_CTX_add1_credential(state->context.get(), identity->credential.get()) != 1
        || SSL_CTX_set_num_tickets(state->context.get(), 0) != 1) return kUnsupportedProvider;
    SSL_CTX_set_options(state->context.get(), SSL_OP_NO_TICKET | SSL_OP_NO_QUERY_MTU);
    SSL_CTX_set_session_cache_mode(state->context.get(), SSL_SESS_CACHE_OFF);
    SSL_CTX_set_early_data_enabled(state->context.get(), 0);
    SSL_CTX_set_keylog_callback(state->context.get(), nullptr);
    SSL_CTX_set_current_time_cb(state->context.get(), current_time);
    SSL_CTX_set_max_cert_list(state->context.get(), kMaxCertificateBytes);
    SSL_CTX_set_custom_verify(state->context.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, verify_peer);
    state->ssl.reset(SSL_new(state->context.get()));
    const auto *method = datagram_method();
    if (!state->ssl || method == nullptr) return kUnsupportedProvider;
    bssl::UniquePtr<BIO> input(BIO_new(method));
    bssl::UniquePtr<BIO> output_bio(BIO_new(method));
    if (!input || !output_bio) return kResourceLimit;
    BIO_set_data(input.get(), &state->input_io);
    BIO_set_data(output_bio.get(), &state->output_io);
    SSL_set0_rbio(state->ssl.get(), input.release());
    SSL_set0_wbio(state->ssl.get(), output_bio.release());
    if (SSL_set_mtu(state->ssl.get(), kMtu) != 1) return kUnsupportedProvider;
    if (state->is_server) SSL_set_accept_state(state->ssl.get());
    else SSL_set_connect_state(state->ssl.get());
    const int result = pump(*state);
    if (result != kOk) return result;
    *output = state.release();
    return kOk;
  } catch (const std::bad_alloc &) {
    return kResourceLimit;
  } catch (...) {
    return kHandshake;
  }
}

extern "C" void ki_rtc_dtls_free(ki_rtc_dtls_connection *state) {
  ClockScope clock(state == nullptr ? 0 : state->now_micros);
  delete state;
}

extern "C" int ki_rtc_dtls_receive(ki_rtc_dtls_connection *state, const uint8_t *datagram,
                                   size_t length, uint64_t now) {
  return guarded(state, [&](auto &connection) -> int {
    if (connection.closed) return connection.error == kOk ? kClosed : connection.error;
    if (datagram == nullptr || length == 0 || length > kMaxDatagram || connection.incoming.size() >= kMaxQueue) {
      return abort_connection(connection, kResourceLimit);
    }
    if (update_time(connection, now) != kOk) return connection.error;
    if (!connection.complete) {
      if (++connection.handshake_datagrams > kMaxHandshakeDatagrams
          || connection.handshake_input_bytes > kMaxHandshakeBytes - length) return abort_connection(connection, kResourceLimit);
      connection.handshake_input_bytes += length;
    }
    connection.incoming.emplace_back(datagram, datagram + length);
    return pump(connection);
  });
}

extern "C" int ki_rtc_dtls_write(ki_rtc_dtls_connection *state, const uint8_t *plaintext,
                                 size_t length, uint64_t now) {
  return guarded(state, [&](auto &connection) -> int {
    if (connection.closed) return connection.error == kOk ? kClosed : connection.error;
    if (update_time(connection, now) != kOk) return connection.error;
    if (!connection.complete || !floor_is_current(connection)) return abort_connection(connection, kDowngrade);
    if (plaintext == nullptr || length == 0 || length > kMaxApplicationDatagram) return kResourceLimit;
    if (connection.pending_writes.size() >= kMaxQueue
        || connection.pending_write_bytes > kMaxApplicationBytes - length) return kResourceLimit;
    connection.pending_writes.emplace_back(plaintext, plaintext + length);
    connection.pending_write_bytes += length;
    return pump(connection);
  });
}

extern "C" size_t ki_rtc_dtls_pop_datagram(ki_rtc_dtls_connection *state, uint8_t *output, size_t capacity) {
  if (state == nullptr || output == nullptr || state->outgoing.empty()) return 0;
  const auto &datagram = state->outgoing.front();
  if (capacity < datagram.size()) return 0;
  const auto length = datagram.size();
  std::memcpy(output, datagram.data(), length);
  state->outgoing.pop_front();
  if (!state->closed) state->work_pending = true;
  return length;
}

extern "C" size_t ki_rtc_dtls_pop_application(ki_rtc_dtls_connection *state, uint8_t *output, size_t capacity) {
  if (state == nullptr || output == nullptr || state->application.empty()) return 0;
  auto &plaintext = state->application.front();
  if (capacity < plaintext.size()) return 0;
  const auto length = plaintext.size();
  std::memcpy(output, plaintext.data(), length);
  OPENSSL_cleanse(plaintext.data(), length);
  state->application.pop_front();
  state->application_bytes -= length;
  if (!state->closed) state->work_pending = true;
  return length;
}

extern "C" int ki_rtc_dtls_timeout(ki_rtc_dtls_connection *state, uint64_t now) {
  return guarded(state, [&](auto &connection) -> int {
    if (connection.closed) return connection.error == kOk ? kClosed : connection.error;
    if (update_time(connection, now) != kOk) return connection.error;
    ClockScope clock(now);
    ERR_clear_error();
    const int result = DTLSv1_handle_timeout(connection.ssl.get());
    if (result < 0) {
      // The provider retries a blocked retransmission through its original
      // handshake/read operation, not by replaying an already sealed packet.
      const int error = blocked_or_failed(connection, result, connection.complete);
      if (error != kOk || connection.closed) return error;
    }
    return pump(connection);
  });
}

extern "C" int ki_rtc_dtls_timeout_delay(const ki_rtc_dtls_connection *state, uint64_t *delay) {
  if (state == nullptr || delay == nullptr || state->closed || !state->ssl) return 0;
  if (state->work_pending) { *delay = 0; return 1; }
  ClockScope clock(state->now_micros);
  timeval timeout{};
  uint64_t remaining = std::numeric_limits<uint64_t>::max();
  if (DTLSv1_get_timeout(state->ssl.get(), &timeout) == 1) {
    if (timeout.tv_sec < 0 || timeout.tv_usec < 0 || timeout.tv_usec >= 1000000) { *delay = 0; return 1; }
    remaining = static_cast<uint64_t>(timeout.tv_sec) * 1000000 + static_cast<uint64_t>(timeout.tv_usec);
  }
  const uint64_t elapsed = state->now_micros - state->started_micros;
  const uint64_t lifetime = state->complete ? kMaximumLifetimeMicros : kHandshakeMicros;
  remaining = std::min(remaining, elapsed >= lifetime ? uint64_t{0} : lifetime - elapsed);
  *delay = remaining;
  return 1;
}

extern "C" int ki_rtc_dtls_negotiated(const ki_rtc_dtls_connection *state, struct ki_rtc_dtls_negotiated *output) {
  if (state == nullptr || output == nullptr || !state->complete || state->error != kOk
      || (state->closed && !state->peer_closed) || !floor_is_current(*state)) return 0;
  *output = state->selected;
  return 1;
}

extern "C" int ki_rtc_dtls_is_closed(const ki_rtc_dtls_connection *state) {
  return state == nullptr || state->closed ? 1 : 0;
}

extern "C" int ki_rtc_dtls_export(const ki_rtc_dtls_connection *state, const uint8_t *label, size_t label_length,
                                  const uint8_t *context, size_t context_length, uint8_t *output, size_t output_length) {
  if (output == nullptr || output_length == 0 || output_length > 4096) return kInvalidConfiguration;
  OPENSSL_cleanse(output, output_length);
  if (state == nullptr || state->closed || !state->complete || !floor_is_current(*state)) return kDowngrade;
  if (label == nullptr || label_length == 0 || label_length > 128 || context_length > 16384
      || (context == nullptr && context_length != 0)) return kInvalidConfiguration;
  for (size_t index = 0; index < label_length; ++index) {
    if (label[index] < 0x21 || label[index] > 0x7e) return kInvalidConfiguration;
  }
  ClockScope clock(state->now_micros);
  ERR_clear_error();
  if (SSL_export_keying_material(state->ssl.get(), output, output_length,
      reinterpret_cast<const char *>(label), label_length, context, context_length, 1) != 1) {
    OPENSSL_cleanse(output, output_length);
    return kHandshake;
  }
  return kOk;
}

extern "C" int ki_rtc_dtls_close(ki_rtc_dtls_connection *state, uint64_t now) {
  return guarded(state, [&](auto &connection) -> int {
    const bool can_notify = connection.ssl && connection.complete
        && (!connection.closed || connection.peer_closed)
        && connection.pending_writes.empty() && !connection.read_needs_write
        && connection.error == kOk;
    connection.outgoing.clear();
    connection.now_micros = std::max(connection.now_micros, now);
    ClockScope clock(connection.now_micros);
    if (can_notify) {
      connection.closed = false;
      ERR_clear_error();
      // A pending application write is never retried during cancellation.
      SSL_shutdown(connection.ssl.get());
    }
    connection.closed = true;
    connection.peer_closed = false;
    connection.read_needs_write = false;
    connection.complete = false;
    connection.selected = {};
    connection.work_pending = false;
    connection.incoming.clear();
    clear_sensitive(connection.application);
    clear_sensitive(connection.pending_writes);
    connection.application_bytes = 0;
    connection.pending_write_bytes = 0;
    connection.ssl.reset();
    connection.context.reset();
    return kOk;
  });
}
