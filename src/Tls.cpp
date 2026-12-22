// Bazarish project (c) 2026
#include "bazarish/Tls.hpp"
#include "bazarish/PathText.hpp"

#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"
#include "bazarish/PrivateFile.hpp"

#include "OpenSslHandles.hpp"

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <chrono>
#include <memory>
#include <stdexcept>

namespace fs = std::filesystem;

namespace bazarish::tls {

namespace {

constexpr const char* kCertificateName = "ops-cert.pem";
constexpr const char* kKeyName = "ops-key.pem";
constexpr const char* kSubject = "bazarish";
constexpr std::chrono::years kValidity{10};
constexpr long kValiditySeconds = std::chrono::duration_cast<std::chrono::seconds>(kValidity).count();
constexpr std::size_t kSerialBytes = 16;
constexpr std::size_t kPinDigits = 64;
constexpr std::string_view kHexDigits = "0123456789abcdef";

using ossl::BioPtr;
using ossl::BlockPtr;
using ossl::X509NamePtr;
using ossl::X509Ptr;

std::string pinOfSpki(X509* const certificate)
{
    unsigned char* raw = nullptr;
    const int length = i2d_X509_PUBKEY(X509_get_X509_PUBKEY(certificate), &raw);
    const BlockPtr der(raw);
    if (length <= 0 || !der) {
        throw std::runtime_error("tls: the certificate carries no key");
    }
    return toHex(keyDigest(Bytes(der.get(), der.get() + length)));
}

X509Ptr readCertificate(const fs::path& path)
{
    const std::string pem = readFileText(path);
    const BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) {
        throw std::runtime_error("tls: cannot read " + utf8OfPath(path));
    }
    X509Ptr certificate(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    if (!certificate) {
        throw std::runtime_error("tls: " + utf8OfPath(path) + " is not a certificate");
    }
    return certificate;
}

X509Ptr issueSelfSigned(const Key& key)
{
    X509Ptr certificate(X509_new());
    if (!certificate) {
        throw std::runtime_error("tls: cannot make a certificate");
    }
    // X509_set_version takes the version number less one: 2 is v3.
    constexpr long kVersionV3 = 2;
    if (X509_set_version(certificate.get(), kVersionV3) != 1) {
        throw std::runtime_error("tls: cannot set the certificate version");
    }
    const Bytes serial = randomBytes(kSerialBytes);
    const ossl::BignumPtr number(
        BN_bin2bn(serial.data(), static_cast<int>(serial.size()), nullptr));
    if (!number
        || BN_to_ASN1_INTEGER(number.get(), X509_get_serialNumber(certificate.get())) == nullptr) {
        throw std::runtime_error("tls: cannot set the certificate serial");
    }
    if (X509_gmtime_adj(X509_getm_notBefore(certificate.get()), 0) == nullptr
        || X509_gmtime_adj(X509_getm_notAfter(certificate.get()), kValiditySeconds) == nullptr) {
        throw std::runtime_error("tls: cannot set the certificate validity");
    }
    const X509NamePtr name(X509_NAME_new());
    if (!name
        || X509_NAME_add_entry_by_txt(name.get(), "CN", MBSTRING_ASC,
               reinterpret_cast<const unsigned char*>(kSubject), -1, -1, 0)
            != 1
        || X509_set_subject_name(certificate.get(), name.get()) != 1) {
        throw std::runtime_error("tls: cannot name the certificate");
    }
    if (X509_set_issuer_name(certificate.get(), name.get()) != 1
        || X509_set_pubkey(certificate.get(), key.raw()) != 1) {
        throw std::runtime_error("tls: cannot fill the certificate");
    }
    // Ed25519 signs the message itself, so it takes no digest.
    if (X509_sign(certificate.get(), key.raw(), nullptr) == 0) {
        throw std::runtime_error("tls: cannot sign the certificate");
    }
    return certificate;
}

std::string certificatePem(X509* const certificate)
{
    const BioPtr bio(BIO_new(BIO_s_mem()));
    if (!bio || PEM_write_bio_X509(bio.get(), certificate) != 1) {
        throw std::runtime_error("tls: cannot write the certificate");
    }
    char* data = nullptr;
    const long length = BIO_get_mem_data(bio.get(), &data);
    if (length <= 0 || data == nullptr) {
        throw std::runtime_error("tls: the certificate came out empty");
    }
    return std::string(data, static_cast<std::size_t>(length));
}

}  // namespace

Credential selfSigned(const fs::path& stateDir)
{
    Credential credential;
    credential.certificate = stateDir / kCertificateName;
    credential.key = stateDir / kKeyName;
    if (fs::exists(credential.certificate) && fs::exists(credential.key)) {
        credential.pin = pinOfCertificate(credential.certificate);
        return credential;
    }
    fs::create_directories(stateDir);
    const Key key = Key::generateSigning();
    const X509Ptr certificate = issueSelfSigned(key);
    writeFileAtomic(credential.certificate, certificatePem(certificate.get()));
    writePrivateFile(credential.key, key.privatePem());
    credential.pin = pinOfSpki(certificate.get());
    return credential;
}

std::string pinOf(SSL* const connection)
{
    const X509Ptr certificate(SSL_get1_peer_certificate(connection));
    if (!certificate) {
        return {};
    }
    return pinOfSpki(certificate.get());
}

std::string pinOfCertificate(const fs::path& certificate)
{
    return pinOfSpki(readCertificate(certificate).get());
}

std::string pinOfDer(const Bytes& certificate)
{
    const unsigned char* at = certificate.data();
    const X509Ptr read(d2i_X509(nullptr, &at, static_cast<long>(certificate.size())));
    return read ? pinOfSpki(read.get()) : std::string();
}

bool isPin(const std::string_view text)
{
    return text.size() == kPinDigits && text.find_first_not_of(kHexDigits) == std::string_view::npos;
}

}  // namespace bazarish::tls
