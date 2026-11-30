#include <openssl/aead.h>
#include <openssl/mem.h>
#include <openssl/sha2.h>

#include <armadillo>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <exception>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Bytes = std::vector<std::uint8_t>;
using U64 = std::uint64_t;

void require(bool condition, const std::string &message) {
  if (!condition) {
    throw std::runtime_error(message);
  }
}

int hex_nibble(char value) {
  if (value >= '0' && value <= '9') return value - '0';
  if (value >= 'a' && value <= 'f') return value - 'a' + 10;
  if (value >= 'A' && value <= 'F') return value - 'A' + 10;
  return -1;
}

Bytes decode_hex(std::string_view text) {
  require(text.size() % 2 == 0, "odd-length hexadecimal test vector");
  Bytes output;
  output.reserve(text.size() / 2);
  for (std::size_t i = 0; i < text.size(); i += 2) {
    const int high = hex_nibble(text[i]);
    const int low = hex_nibble(text[i + 1]);
    require(high >= 0 && low >= 0, "invalid hexadecimal test vector");
    output.push_back(static_cast<std::uint8_t>((high << 4) | low));
  }
  return output;
}

std::string encode_hex(const std::uint8_t *data, std::size_t size) {
  std::ostringstream output;
  output << std::hex << std::setfill('0');
  for (std::size_t i = 0; i < size; ++i) {
    output << std::setw(2) << static_cast<unsigned>(data[i]);
  }
  return output.str();
}

std::size_t test_sha256() {
  struct Vector { const char *message; const char *digest; };
  static constexpr Vector vectors[] = {
      {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
      {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
  };
  std::size_t checks = 0;
  for (const auto &vector : vectors) {
    const auto *message = reinterpret_cast<const std::uint8_t *>(vector.message);
    const std::size_t size = std::strlen(vector.message);
    const Bytes expected = decode_hex(vector.digest);
    std::array<std::uint8_t, SHA256_DIGEST_LENGTH> one_shot{};
    std::array<std::uint8_t, SHA256_DIGEST_LENGTH> incremental{};
    require(SHA256(message, size, one_shot.data()) == one_shot.data(),
            "SHA256 one-shot call failed");
    require(std::equal(one_shot.begin(), one_shot.end(), expected.begin()),
            "SHA256 known answer mismatch: " +
                encode_hex(one_shot.data(), one_shot.size()));
    ++checks;

    SHA256_CTX context;
    require(SHA256_Init(&context) == 1, "SHA256_Init failed");
    if (size != 0) {
      require(SHA256_Update(&context, message, 1) == 1, "SHA256 first chunk failed");
      require(SHA256_Update(&context, message + 1, size - 1) == 1,
              "SHA256 second chunk failed");
    }
    require(SHA256_Final(incremental.data(), &context) == 1, "SHA256_Final failed");
    OPENSSL_cleanse(&context, sizeof(context));
    require(incremental == one_shot, "SHA256 incremental result differs");
    ++checks;
  }
  return checks;
}

std::size_t test_sha512() {
  struct Vector { const char *message; const char *digest; };
  static constexpr Vector vectors[] = {
      {"",
       "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
       "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"},
      {"abc",
       "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
       "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"},
  };
  std::size_t checks = 0;
  for (const auto &vector : vectors) {
    const auto *message = reinterpret_cast<const std::uint8_t *>(vector.message);
    const std::size_t size = std::strlen(vector.message);
    const Bytes expected = decode_hex(vector.digest);
    std::array<std::uint8_t, SHA512_DIGEST_LENGTH> one_shot{};
    std::array<std::uint8_t, SHA512_DIGEST_LENGTH> incremental{};
    require(SHA512(message, size, one_shot.data()) == one_shot.data(),
            "SHA512 one-shot call failed");
    require(std::equal(one_shot.begin(), one_shot.end(), expected.begin()),
            "SHA512 known answer mismatch: " +
                encode_hex(one_shot.data(), one_shot.size()));
    ++checks;

    SHA512_CTX context;
    require(SHA512_Init(&context) == 1, "SHA512_Init failed");
    if (size != 0) {
      require(SHA512_Update(&context, message, 1) == 1, "SHA512 first chunk failed");
      require(SHA512_Update(&context, message + 1, size - 1) == 1,
              "SHA512 second chunk failed");
    }
    require(SHA512_Final(incremental.data(), &context) == 1, "SHA512_Final failed");
    OPENSSL_cleanse(&context, sizeof(context));
    require(incremental == one_shot, "SHA512 incremental result differs");
    ++checks;
  }
  return checks;
}

struct AeadCleanup {
  EVP_AEAD_CTX *context;
  ~AeadCleanup() { EVP_AEAD_CTX_cleanup(context); }
};

std::size_t test_chacha20_poly1305() {
  // RFC 8439, section 2.8.2; this expected value is independent of the build.
  const Bytes key = decode_hex(
      "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const Bytes nonce = decode_hex("070000004041424344454647");
  const Bytes aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
  const Bytes plaintext = decode_hex(
      "4c616469657320616e642047656e746c656d656e206f662074686520636c6173"
      "73206f66202739393a204966204920636f756c64206f6666657220796f75206f"
      "6e6c79206f6e652074697020666f7220746865206675747572652c2073756e73"
      "637265656e20776f756c642062652069742e");
  Bytes expected = decode_hex(
      "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
      "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
      "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
      "3ff4def08e4b7a9de576d26586cec64b6116");
  const Bytes tag = decode_hex("1ae10b594f09e26a7e902ecbd0600691");
  expected.insert(expected.end(), tag.begin(), tag.end());

  EVP_AEAD_CTX context;
  EVP_AEAD_CTX_zero(&context);
  require(EVP_AEAD_CTX_init(&context, EVP_aead_chacha20_poly1305(), key.data(),
                            key.size(), EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr) == 1,
          "EVP_AEAD_CTX_init failed");
  AeadCleanup cleanup{&context};
  std::size_t checks = 1;

  const EVP_AEAD *algorithm = EVP_aead_chacha20_poly1305();
  const std::size_t overhead = EVP_AEAD_max_overhead(algorithm);
  Bytes sealed(plaintext.size() + overhead, 0xa5);
  std::size_t sealed_size = 0;
  require(EVP_AEAD_CTX_seal(&context, sealed.data(), &sealed_size, sealed.size(),
                            nonce.data(), nonce.size(), plaintext.data(), plaintext.size(),
                            aad.data(), aad.size()) == 1,
          "ChaCha20-Poly1305 seal failed");
  sealed.resize(sealed_size);
  require(sealed == expected, "RFC 8439 AEAD known answer mismatch");
  ++checks;

  Bytes opened(plaintext.size(), 0xa5);
  std::size_t opened_size = 0;
  require(EVP_AEAD_CTX_open(&context, opened.data(), &opened_size, opened.size(),
                            nonce.data(), nonce.size(), sealed.data(), sealed.size(),
                            aad.data(), aad.size()) == 1,
          "ChaCha20-Poly1305 open failed");
  opened.resize(opened_size);
  require(opened == plaintext, "ChaCha20-Poly1305 round-trip mismatch");
  ++checks;

  Bytes tampered = sealed;
  tampered[tampered.size() / 2] ^= 1U;
  std::fill(opened.begin(), opened.end(), 0xa5);
  opened_size = 123;
  require(EVP_AEAD_CTX_open(&context, opened.data(), &opened_size, opened.size(),
                            nonce.data(), nonce.size(), tampered.data(), tampered.size(),
                            aad.data(), aad.size()) == 0,
          "ChaCha20-Poly1305 accepted tampered input");
  require(opened_size == 0 &&
              std::all_of(opened.begin(), opened.end(),
                          [](std::uint8_t value) { return value == 0; }),
          "failed AEAD open left partial or nonzero output");
  checks += 2;

  Bytes short_output(sealed.size() - 1, 0xa5);
  sealed_size = 123;
  require(EVP_AEAD_CTX_seal(&context, short_output.data(), &sealed_size,
                            short_output.size(), nonce.data(), nonce.size(),
                            plaintext.data(), plaintext.size(), aad.data(), aad.size()) == 0,
          "ChaCha20-Poly1305 accepted an undersized output buffer");
  require(sealed_size == 0 &&
              std::all_of(short_output.begin(), short_output.end(),
                          [](std::uint8_t value) { return value == 0; }),
          "failed AEAD seal did not clear bounded output");
  checks += 2;
  return checks;
}

struct PageResult { bool valid; U64 value; };

PageResult checked_page_round(U64 request, U64 page_size) {
  if (page_size == 0 || (page_size & (page_size - 1)) != 0) return {false, 0};
  const U64 mask = page_size - 1;
  if (request > std::numeric_limits<U64>::max() - mask) return {false, 0};
  return {true, (request + mask) & ~mask};
}

std::size_t test_page_rounding() {
  constexpr U64 page = 4096;
  constexpr U64 maximum = std::numeric_limits<U64>::max();
  const arma::Col<arma::u64> requests = {
      0, 1, page - 1, page, page + 1, page * 2, maximum - page + 1};
  const arma::Col<arma::u64> expected = {
      0, page, page, page, page * 2, page * 2, maximum - page + 1};
  arma::Col<arma::u64> actual(requests.n_elem);
  for (arma::uword i = 0; i < requests.n_elem; ++i) {
    const PageResult result = checked_page_round(requests[i], page);
    require(result.valid, "valid page-rounding input was rejected");
    actual[i] = result.value;
  }
  require(arma::all(actual == expected), "Armadillo page-rounding differential failed");
  require(!checked_page_round(1, 0).valid, "zero page size was accepted");
  require(!checked_page_round(1, 3).valid, "non-power-of-two page size was accepted");
  require(!checked_page_round(maximum, page).valid, "page rounding overflowed");
  require(!checked_page_round(maximum - page + 2, page).valid,
          "page rounding failed at the upper boundary");
  return 5;
}

struct GrowthResult { bool valid; U64 capacity; unsigned expansions; };

GrowthResult checked_growth(U64 required, U64 initial, U64 maximum) {
  if (initial == 0 || maximum < initial) return {false, 0, 0};
  U64 capacity = initial;
  unsigned expansions = 0;
  while (capacity < required && expansions < 2) {
    if (capacity > maximum / 2) {
      if (capacity == maximum) break;
      capacity = maximum;
    } else {
      capacity *= 2;
    }
    ++expansions;
  }
  if (capacity < required) return {false, capacity, expansions};
  return {true, capacity, expansions};
}

std::size_t test_capacity_growth() {
  const arma::Col<arma::u64> initial = {4096, 4096, 4096, 4096, 1024};
  const arma::Col<arma::u64> required = {1, 4096, 4097, 8193, 4000};
  const arma::Col<arma::u64> factors = {1, 1, 2, 4, 4};
  const arma::Col<arma::u64> expansions = {0, 0, 1, 2, 2};
  const arma::Col<arma::u64> expected = initial % factors;
  arma::Col<arma::u64> actual(initial.n_elem);
  arma::Col<arma::u64> actual_expansions(initial.n_elem);
  for (arma::uword i = 0; i < initial.n_elem; ++i) {
    const GrowthResult result = checked_growth(required[i], initial[i], 65536);
    require(result.valid, "valid capacity-growth input was rejected");
    actual[i] = result.capacity;
    actual_expansions[i] = result.expansions;
  }
  if (!arma::all(actual == expected)) {
    std::ostringstream detail;
    actual.t().raw_print(detail, "actual capacity:");
    expected.t().raw_print(detail, "expected capacity:");
    throw std::runtime_error("Armadillo capacity-growth differential failed\n" +
                             detail.str());
  }
  require(arma::all(actual_expansions == expansions),
          "capacity-growth expansion count differs");

  const GrowthResult clamped = checked_growth(9000, 5000, 9000);
  require(clamped.valid && clamped.capacity == 9000 && clamped.expansions == 1,
          "capacity clamp to the configured maximum failed");
  require(!checked_growth(1, 0, 4096).valid, "zero initial capacity was accepted");
  require(!checked_growth(1, 8192, 4096).valid, "initial capacity exceeded maximum");
  const GrowthResult exhausted = checked_growth(4097, 1024, 65536);
  require(!exhausted.valid && exhausted.expansions == 2,
          "growth beyond two expansions was not rejected");
  const GrowthResult near_overflow =
      checked_growth(std::numeric_limits<U64>::max(),
                     std::numeric_limits<U64>::max() / 2 + 1,
                     std::numeric_limits<U64>::max());
  require(near_overflow.valid && near_overflow.capacity == std::numeric_limits<U64>::max(),
          "capacity growth overflowed near UINT64_MAX");
  return 7;
}

bool allocation_request_allowed(U64 request_number) {
  return request_number >= 1 && request_number <= 2;
}

std::size_t test_retry_budget() {
  const arma::Col<arma::u64> requests = {
      0, 1, 2, 3, 4, std::numeric_limits<arma::u64>::max()};
  const arma::Col<arma::u64> expected = {0, 1, 1, 0, 0, 0};
  arma::Col<arma::u64> actual(requests.n_elem);
  for (arma::uword i = 0; i < requests.n_elem; ++i) {
    actual[i] = allocation_request_allowed(requests[i]) ? 1 : 0;
  }
  require(arma::all(actual == expected),
          "Armadillo allocation retry-budget differential failed");
  require(!allocation_request_allowed(3), "third allocation request was not rejected");
  return 2;
}

struct Result {
  std::string id;
  bool passed = false;
  std::size_t checks = 0;
  std::string error;
};

std::string json_escape(const std::string &input) {
  std::ostringstream output;
  for (const unsigned char value : input) {
    switch (value) {
      case '"': output << "\\\""; break;
      case '\\': output << "\\\\"; break;
      case '\b': output << "\\b"; break;
      case '\f': output << "\\f"; break;
      case '\n': output << "\\n"; break;
      case '\r': output << "\\r"; break;
      case '\t': output << "\\t"; break;
      default:
        if (value < 0x20) {
          output << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
                 << static_cast<unsigned>(value) << std::dec;
        } else {
          output << static_cast<char>(value);
        }
    }
  }
  return output.str();
}

void write_report(const std::string &path, const std::vector<Result> &results,
                  bool complete) {
  std::ofstream output(path, std::ios::trunc);
  require(output.is_open(), "cannot open fusion report: " + path);
  output << "{\n  \"schema\": 1,\n  \"complete\": "
         << (complete ? "true" : "false") << ",\n  \"results\": [\n";
  for (std::size_t i = 0; i < results.size(); ++i) {
    const Result &result = results[i];
    output << "    {\"id\": \"" << json_escape(result.id)
           << "\", \"passed\": " << (result.passed ? "true" : "false")
           << ", \"checks\": " << result.checks << ", \"error\": \""
           << json_escape(result.error) << "\"}";
    output << (i + 1 == results.size() ? "\n" : ",\n");
  }
  output << "  ]\n}\n";
  output.close();
  require(output.good(), "failed to write fusion report: " + path);
}

}  // namespace

int main(int argc, char **argv) {
  if (argc != 3 || std::string_view(argv[1]) != "--report") {
    std::cerr << "usage: lifox-fusion-verify --report PATH\n";
    return 2;
  }
  const std::string report_path = argv[2];
  try {
    write_report(report_path, {}, false);
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 2;
  }

  const std::vector<std::pair<std::string, std::function<std::size_t()>>> tests = {
      {"security.boringssl.sha256", test_sha256},
      {"security.boringssl.sha512", test_sha512},
      {"security.boringssl.chacha20_poly1305", test_chacha20_poly1305},
      {"math.armadillo.page_rounding", test_page_rounding},
      {"math.armadillo.capacity_growth", test_capacity_growth},
      {"math.armadillo.retry_budget", test_retry_budget},
  };
  std::vector<Result> results;
  bool all_passed = true;
  for (const auto &[id, test] : tests) {
    Result result;
    result.id = id;
    try {
      result.checks = test();
      result.passed = true;
    } catch (const std::exception &error) {
      result.error = error.what();
    } catch (...) {
      result.error = "unknown non-standard exception";
    }
    std::cout << (result.passed ? "PASS " : "FAIL ") << result.id;
    if (result.passed) {
      std::cout << " (" << result.checks << " checks)\n";
    } else {
      std::cout << ": " << result.error << '\n';
      all_passed = false;
    }
    results.push_back(std::move(result));
  }

  try {
    write_report(report_path, results, true);
  } catch (const std::exception &error) {
    std::cerr << error.what() << '\n';
    return 2;
  }
  std::cout << "Fusion verification: " << (all_passed ? "PASS" : "FAIL")
            << ", " << results.size() << " interfaces executed\n";
  return all_passed ? 0 : 1;
}
