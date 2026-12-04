// Bazarish project (c) 2026
#include "bazarish/Bytes.hpp"
#include "bazarish/Crypto.hpp"

#include "TestUtil.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>

using namespace bazarish;

namespace {

// SHA-256("abc") XOR SHA3-256("abc"), computed with Python's hashlib.
const std::string kAbcKeyDigest = "80e04b18c0e3ea58451d57f3367db29e355c69cda88a28c7f2af1d24e343009f";

std::string encryptedPemOf(const Key& key)
{
    std::string passphrase = "correct horse battery staple";
    BIO* const bio = BIO_new(BIO_s_mem());
    CHECK(bio != nullptr);
    CHECK(PEM_write_bio_PrivateKey(bio, key.raw(), EVP_aes_256_cbc(),
              reinterpret_cast<unsigned char*>(passphrase.data()), static_cast<int>(passphrase.size()), nullptr,
              nullptr)
        == 1);
    char* data = nullptr;
    const long size = BIO_get_mem_data(bio, &data);
    std::string pem(data, static_cast<std::size_t>(size));
    BIO_free(bio);
    return pem;
}

}  // namespace

int main()
try {
    const Key signing = Key::generateSigning();
    const Bytes message = {'b', 'a', 'z', 'a', 'r', 'i', 's', 'h'};
    const Bytes signature = sign(signing, message);
    CHECK(signing.isA(kClassicalSigningAlgorithm));
    CHECK(signature.size() == 64);
    CHECK(verify(signing, message, signature));

    Bytes tampered = message;
    tampered[0] ^= 0x01;
    CHECK(!verify(signing, tampered, signature));
    Bytes badSignature = signature;
    badSignature[0] ^= 0x01;
    CHECK(!verify(signing, message, badSignature));

    const Key other = Key::generateSigning();
    CHECK(!verify(other, message, signature));

    const std::string fingerprint = signing.fingerprint();
    CHECK(fingerprint.size() == kFingerprintTextLength);
    const Key publicOnly = Key::fromPublicDer(signing.publicDer());
    {
        Bytes padded = signing.publicDer();
        padded.push_back(0);
        CHECK_THROWS(Key::fromPublicDer(padded));
    }
    CHECK(!publicOnly.hasPrivate());
    CHECK(publicOnly.fingerprint() == fingerprint);
    CHECK(toHex(keyDigest({'a', 'b', 'c'})) == kAbcKeyDigest);
    CHECK(fingerprint == toBase32(keyDigest(signing.publicDer())));

    const Key restored = Key::fromPrivatePem(signing.privatePem());
    CHECK(restored.hasPrivate());
    CHECK(restored.fingerprint() == fingerprint);
    CHECK(verify(restored, message, signature));

    CHECK_THROWS(sign(publicOnly, message));
    CHECK_THROWS(publicOnly.privatePem());
    CHECK_THROWS(publicOnly.privatePemSecret());
    {
        const Key sealing = Key::generateSealing();
        const std::string pem = sealing.privatePem();
        CHECK(sealing.privatePemSecret().bytes() == Bytes(pem.begin(), pem.end()));
    }

    const Key reader = Key::generateX25519();
    const Key rebuilt = Key::fromRawX25519Private(reader.rawPrivate());
    CHECK(rebuilt.rawPublic() == reader.rawPublic());
    CHECK(rebuilt.rawPrivate() == reader.rawPrivate());
    CHECK_THROWS(Key::fromRawX25519Private(Bytes(reader.rawPrivate().size() - 1)));

    const Key sealing = Key::generateSealing();
    CHECK(sealing.hasPrivate());
    CHECK(sealing.fingerprint() != fingerprint);
    const Key sealingPublic = Key::fromPublicDer(sealing.publicDer());
    CHECK(sealingPublic.fingerprint() == sealing.fingerprint());

    const Key pq = Key::generateSigningPq();
    CHECK(pq.isA(kPqSigningAlgorithm));
    CHECK(!pq.isA(kClassicalSigningAlgorithm));
    const Bytes pqSignature = sign(pq, message);
    CHECK(pqSignature.size() == 3309);
    CHECK(verify(pq, message, pqSignature));
    CHECK(!verify(pq, tampered, pqSignature));
    const Key pqPublic = Key::fromPublicDer(pq.publicDer());
    CHECK(verify(pqPublic, message, pqSignature));
    const Key pqRestored = Key::fromPrivatePem(pq.privatePem());
    CHECK(pqRestored.fingerprint() == pq.fingerprint());

    const Identity identity = Identity::generate();
    CHECK(identity.fingerprint().size() == kFingerprintTextLength);
    CHECK(identity.fingerprint()
        == hybridFingerprint(identity.classical().publicDer(), identity.pq().publicDer()));
    CHECK(identity.fingerprint() != identity.classical().fingerprint());
    const Identity restoredIdentity = Identity::fromPrivatePem(identity.privatePem());
    CHECK(restoredIdentity.fingerprint() == identity.fingerprint());
    CHECK_THROWS(Identity(Key::generateSigningPq(), Key::generateSigning()));

    const std::string encryptedPem = encryptedPemOf(signing);
    CHECK(encryptedPem.find("ENCRYPTED") != std::string::npos);
    CHECK_THROWS(Key::fromPrivatePem(encryptedPem));
    CHECK_THROWS(Identity::fromPrivatePem(encryptedPem + encryptedPemOf(identity.pq())));

    {
        const std::string pair = Key::generateSealing().privatePem();
        const std::size_t second = pair.find("-----BEGIN", 1);
        CHECK(second != std::string::npos);
        CHECK(Key::fromPrivatePem(pair + "\n").hasKem());
        CHECK(!Key::fromPrivatePem(pair.substr(0, second) + "\n").hasKem());
        std::string damaged = pair;
        damaged[pair.find('\n', second) + 1] = '*';
        CHECK_THROWS(Key::fromPrivatePem(damaged));
        CHECK_THROWS(Key::fromPrivatePem(pair.substr(0, pair.rfind("-----END"))));
        CHECK_THROWS(Key::fromPrivatePem(pair.substr(0, second) + "garbage"));
    }

    const Bytes abc = {'a', 'b', 'c'};
    CHECK(toHex(sha256(abc))
        == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    {
        Bytes blob;
        for (int i = 0; i < 200000; ++i) {
            blob.push_back(static_cast<unsigned char>(i * 7 + 3));
        }
        const testutil::ScratchDir scratch("sha256file");
        const std::filesystem::path& dir = scratch.path();
        const std::filesystem::path tmp = dir / "blob.bin";
        {
            std::ofstream out(tmp, std::ios::binary);
            out.write(reinterpret_cast<const char*>(blob.data()),
                static_cast<std::streamsize>(blob.size()));
        }
        CHECK(sha256File(tmp) == sha256(blob));
        CHECK_THROWS(sha256File(dir / "no-such-file.bin"));
    }

    {
        const Bytes key(kAeadKeyBytes, 0x11);
        const Bytes nonce(kAeadNonceBytes, 0x22);
        const Bytes plain = {'c', 'a', 'l', 'l', ' ', 'm', 'e', 'd', 'i', 'a'};
        const Bytes sealed = aeadSeal(key, nonce, plain);
        CHECK(sealed.size() == plain.size() + kAeadTagBytes);
        CHECK(sealed != plain);
        const std::optional<SecretBytes> opened = aeadOpen(key, nonce, sealed);
        CHECK(opened.has_value());
        CHECK(opened->bytes() == plain);

        Bytes tampered = sealed;
        tampered[0] ^= 0x01;
        CHECK(!aeadOpen(key, nonce, tampered).has_value());

        Bytes otherKey = key;
        otherKey[31] ^= 0x01;
        CHECK(!aeadOpen(otherKey, nonce, sealed).has_value());
        Bytes otherNonce = nonce;
        otherNonce[0] ^= 0x01;
        CHECK(!aeadOpen(key, otherNonce, sealed).has_value());

        const Bytes emptySealed = aeadSeal(key, nonce, Bytes{});
        CHECK(emptySealed.size() == kAeadTagBytes);
        const std::optional<SecretBytes> emptyOpened = aeadOpen(key, nonce, emptySealed);
        CHECK(emptyOpened.has_value() && emptyOpened->empty());

        CHECK(!aeadOpen(key, nonce, Bytes(kAeadTagBytes - 1, 0)).has_value());

        CHECK_THROWS(aeadSeal(Bytes(31, 0), nonce, plain));

        const Bytes header = {'h', 'e', 'a', 'd'};
        const Bytes bound = aeadSeal(key, nonce, plain, header);
        CHECK(aeadOpen(key, nonce, bound, header)->bytes() == plain);
        CHECK(bound.size() == plain.size() + kAeadTagBytes);
        Bytes otherHeader = header;
        otherHeader[0] ^= 0x01;
        CHECK(!aeadOpen(key, nonce, bound, otherHeader).has_value());
        CHECK(!aeadOpen(key, nonce, bound).has_value());
        CHECK(!aeadOpen(key, nonce, sealed, header).has_value());
        CHECK_THROWS(aeadSeal(key, Bytes(11, 0), plain));
    }

    return 0;
} catch (...) {
    return testutil::failed();
}
