// Bazarish project (c) 2026
#include "bazarish/Hybrid.hpp"
#include "bazarish/JsonRead.hpp"

#include "TestUtil.hpp"

#include "bazarish/Limits.hpp"

#include <openssl/evp.h>
#include <openssl/x509.h>

#include <cstddef>
#include <exception>
#include <stdexcept>
#include <string>

using namespace bazarish;

namespace {

// A frame sealed with the SHA-256 transcript, which no reader opens any longer.
const std::string kLegacySealingPem =
    "-----BEGIN PRIVATE KEY-----\n"
    "MC4CAQAwBQYDK2VuBCIEIChZPklYJRr+X8MjV6As+BZpqRFuFYCkteWVucCmNLZl\n"
    "-----END PRIVATE KEY-----\n"
    "-----BEGIN PRIVATE KEY-----\n"
    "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\n"
    "YQk=\n"
    "-----END PRIVATE KEY-----\n";
const std::string kLegacySealed =
    "a6626374536cb8af405da89f50c26898d7aeb3fc94b88b88636570685820fc46c2396c820b79ecebe0ff8d32ee8773dd"
    "81a9574eb33ac5ee49b976afb02f636b656d5904401773d00f5c9975b16a7b92f6398e79a00625c137c5028bcae40a67"
    "a3c44e12e90b18d513443b2a0b6fdf81dad7f3ee21a7e42368b3ae5898ef9b016895ff208f5f14545397f9002931a7f0"
    "604d7e398350b8b11fb2f0a1f27a23b5f404a151a169b701a726c963861a8c1115aeceaa0446dc9040ffacc6148489d3"
    "d2e02a9eca60190aa9b01c9e677ee352cbd1442fb584b83ee4bbfa6a9c5d8d69c3c3fa37363d10dd88b2f47be68a47a4"
    "59600510d56e609f11d4ed4a269d36e045590c1133ca24354b7747888a80df9e45b5e419c319901bb893d2818c66b339"
    "d09cb00f4f289772d5b738586168fd6142aa6fb7f57c2065db807f751852bf1ce28f79c8c346d24615ef40545dff17a8"
    "4821eb4c8cf7900cc8ca05a02cb6b0218daf5a6289278d76cb6eb9b10f6309450b3baf2a67058c5d53968ecc8a31d338"
    "7d35ddd95cbbe2416803c3c904e780d93653689615bd91bbe5f6a328d100c65f91e940ab3150df1292ee7df9b151cbf9"
    "f41c30fe4f60394be30cdf6196e8ff3bb5cfdd27b78060f299ec936406020ea7b250075c3fc864443201110ac5c5e653"
    "b37ea4c7391453ca2d1717f9b7dba29b4d31a2d6cd6e00876f65980b358f524b9240122ac7bac6c944e3ad732e501800"
    "e8936e5f1b53fbff3ce5eb8d8de03971cf8aa82871646affddaa292043a2dca724835549d4119641526fb00d65b3c957"
    "3d555f608bb10b4b2923c38a34a067eeac6d06cd0af372c0eaf58f3dde676db8c70f090612770c89040ca829e025a61a"
    "dca6fca31910d8399b70b28a65f77cedcb91b3befefe3615cc243373e702a0b5db07884a03c9fd4f5d126946dc7b79f3"
    "5cd966ce5ad07d544657df6446e7d073ba63e60f81ffcca72d662ca528361544d9129f81259c7f2f1affff963584c3d2"
    "87780601bd28121c5b6ba08bf785e7d2dcd5aeb3804d2c59f55e207bc735a9c8af6fec6104421a56e625d2c1b77072f6"
    "37cf75bb3e84d3aea96da8928c116ae621f9713f448cb313bc2414bee80d515c1db58281dfb029c2033d769dced880f7"
    "ec251246ae404341c4f2de55e07aa547da3875b154c7df567c1afbeaa3d436dc2df92b91586484eb81f6784d0dcdaf17"
    "8c2b926075f58dc4c51ac0ecb2ec11b3c07de5e6bc86e3016343fc0d83602b2d22af680cfcc10b0c1e70554816650db0"
    "43ca52929ae9b0fa3b7e7d69ae9f2dc77aaebc58247c937cc6a5617f1ef34e9765ddb71349a2d8d8885467380ca5b484"
    "543157d234e1845c0ed2e05f91fc57b99f940c85e8a67e5c1ac49e531b47e29e306707d3e6fd914a53722ed3f09ccba5"
    "e91cac55a712a224acbb7c442168171fb9dbdef122f3fd5ac72383863e0ba4f633ffe8b11f9bc13f64ad24e39f61677c"
    "cb21ba0a9e0ddbf74fb73b19df11e7ecf0164120acff809748552c96b4e3e8d397be202ce1689100263b5b33947f7ba1"
    "2b5de7d3cc99af686e907af081c8a35d75ea5395e31a0ea0802b1a22dcc731d57d74a9f168bec492823b125b82c61f58"
    "04851622c8636b6964420102616e4c8996aaaecb1ab313f57a4f21617601";

nlohmann::json decode(const Bytes& frame)
{
    return bazarish::parseCbor(frame);
}

Bytes encode(const nlohmann::json& frame)
{
    return nlohmann::json::to_cbor(frame);
}

Bytes bytesOf(const nlohmann::json& value)
{
    const nlohmann::json::binary_t& binary = value.get_binary();
    return Bytes(binary.begin(), binary.end());
}

// A pair with an X25519 half and an ML-KEM-512 half: a KEM, but not the one the project takes.
Key weakerPair()
{
    EVP_PKEY* const kem = EVP_PKEY_Q_keygen(nullptr, nullptr, "ML-KEM-512");
    CHECK(kem != nullptr);
    unsigned char* der = nullptr;
    const int length = i2d_PUBKEY(kem, &der);
    CHECK(length > 0);
    const Bytes kemDer(der, der + length);
    OPENSSL_free(der);
    EVP_PKEY_free(kem);
    const nlohmann::json pair = {
        {"t", "bzsk1"},
        {"c", nlohmann::json::binary(Key::generateX25519().publicDer())},
        {"q", nlohmann::json::binary(kemDer)},
    };
    return Key::fromPublicDer(nlohmann::json::to_cbor(pair));
}

}  // namespace

int main()
try {
    {
        const Key weaker = weakerPair();
        CHECK(weaker.hasKem());
        CHECK_THROWS(hybrid::seal(Bytes{'x'}, weaker, {}));
    }

    {
        constexpr std::size_t kLargeBodyFrom = 64 * 1024;
        const Key recipient = Key::generateSealing();
        for (const std::size_t size : {std::size_t{0}, std::size_t{1}, kLargeBodyFrom - 1,
                 kLargeBodyFrom, kMaxSealedBodyBytes}) {
            const std::size_t sealed
                = hybrid::seal(Bytes(size, 0x2a), recipient, Bytes(hybrid::kMaxSealKidBytes, 0x6b))
                      .size();
            CHECK(sealed <= size + kHybridSealOverheadBytes);
            CHECK(size < kLargeBodyFrom || sealed == size + kHybridSealOverheadBytes);
        }
    }

    const Identity identity = Identity::generate();
    CHECK(identity.classical().isA(kClassicalSigningAlgorithm));
    CHECK(identity.pq().isA(kPqSigningAlgorithm));

    const nlohmann::json body = {{"v", 1}, {"hello", "world"}, {"n", 42}};
    const Bytes frame = hybrid::signJson(body, identity);
    CHECK(!frame.empty());

    const hybrid::VerifiedJson verified = hybrid::verifyJson(frame);
    CHECK(verified.body == body);
    CHECK(verified.identityFingerprint == identity.fingerprint());
    CHECK(verified.signerClassicalDer == identity.classical().publicDer());
    CHECK(verified.signerPqDer == identity.pq().publicDer());

    CHECK_THROWS(hybrid::verifyJson(Bytes{0x00, 0x01, 0x02}));
    CHECK_THROWS(hybrid::verifyJson(Bytes(
        frame.begin(), frame.begin() + static_cast<std::ptrdiff_t>(frame.size() / 2))));

    {
        nlohmann::json padded = decode(frame);
        padded["x"] = 1;
        CHECK_THROWS(hybrid::verifyJson(encode(padded)));
        nlohmann::json paddedHalf = decode(frame);
        paddedHalf["q"]["x"] = 1;
        CHECK_THROWS(hybrid::verifyJson(encode(paddedHalf)));
    }
    {
        nlohmann::json tampered = decode(frame);
        Bytes bodyBytes = bytesOf(tampered.at("body"));
        bodyBytes[0] ^= 0x01;
        tampered["body"] = nlohmann::json::binary(bodyBytes);
        CHECK_THROWS(hybrid::verifyJson(encode(tampered)));
    }
    {
        nlohmann::json tampered = decode(frame);
        Bytes signature = bytesOf(tampered.at("c").at("sig"));
        signature[0] ^= 0x01;
        tampered["c"]["sig"] = nlohmann::json::binary(signature);
        CHECK_THROWS(hybrid::verifyJson(encode(tampered)));
    }
    {
        nlohmann::json tampered = decode(frame);
        Bytes signature = bytesOf(tampered.at("q").at("sig"));
        signature[0] ^= 0x01;
        tampered["q"]["sig"] = nlohmann::json::binary(signature);
        CHECK_THROWS(hybrid::verifyJson(encode(tampered)));
    }

    {
        nlohmann::json downgraded = decode(frame);
        downgraded["q"]["pub"] = nlohmann::json::binary(Key::generateSigning().publicDer());
        bool refusedOnKeyType = false;
        try {
            hybrid::verifyJson(encode(downgraded));
        } catch (const std::exception& error) {
            refusedOnKeyType
                = std::string(error.what()).find("pq key is not ML-DSA-65") != std::string::npos;
        }
        CHECK(refusedOnKeyType);
    }

    {
        const Identity other = Identity::generate();
        const nlohmann::json otherFrame = decode(hybrid::signJson(body, other));
        nlohmann::json spliced = decode(frame);
        spliced["q"] = otherFrame.at("q");
        CHECK_THROWS(hybrid::verifyJson(encode(spliced)));
        spliced = decode(frame);
        spliced["c"] = otherFrame.at("c");
        CHECK_THROWS(hybrid::verifyJson(encode(spliced)));
    }

    {
        nlohmann::json wrongVersion = decode(frame);
        wrongVersion["v"] = hybrid::kFrameVersion + 1;
        CHECK_THROWS(hybrid::verifyJson(encode(wrongVersion)));
        nlohmann::json wrongAlgorithm = decode(frame);
        wrongAlgorithm["c"]["alg"] = "ED448";
        CHECK_THROWS(hybrid::verifyJson(encode(wrongAlgorithm)));
    }

    {
        const Key legacyKey = Key::fromPrivatePem(kLegacySealingPem);
        CHECK_THROWS(hybrid::unseal(fromHex(kLegacySealed), legacyKey));
    }

    const Key sealing = Key::generateSealing();
    CHECK(sealing.isA(kClassicalSealingAlgorithm));
    CHECK(sealing.kem().isA(kPqKemAlgorithm));

    const Key sealingPublic = Key::fromPublicDer(sealing.publicDer());
    const Bytes plaintext = {'s', 'e', 'a', 'l', 'e', 'd'};
    const Bytes kid = {0x01, 0x00, 0x00, 0x00, 0x0a, 'a', 'b'};
    const Bytes envelope = hybrid::seal(plaintext, sealingPublic, kid);
    CHECK(!envelope.empty());
    CHECK(hybrid::sealedKid(envelope) == kid);
    CHECK(hybrid::unseal(envelope, sealing).bytes() == plaintext);
    CHECK(hybrid::seal(plaintext, sealingPublic, kid) != envelope);

    CHECK_THROWS(hybrid::unseal(envelope, Key::generateSealing()));
    CHECK_THROWS(hybrid::unseal(envelope, sealingPublic));
    CHECK_THROWS(hybrid::seal(plaintext, Key::generateSigning(), kid));
    CHECK_THROWS(hybrid::seal(plaintext, sealingPublic, Bytes(hybrid::kMaxSealKidBytes + 1, 0x01)));
    CHECK_THROWS(hybrid::unseal(Bytes{0x00, 0x01, 0x02}, sealing));
    {
        nlohmann::json padded = decode(envelope);
        padded["x"] = 1;
        CHECK_THROWS(hybrid::unseal(encode(padded), sealing));
        CHECK_THROWS(hybrid::sealedKid(encode(padded)));
    }
    {
        constexpr std::size_t kX25519Bytes = 32;
        nlohmann::json smallOrder = decode(envelope);
        smallOrder["eph"] = nlohmann::json::binary(Bytes(kX25519Bytes, 0));
        CHECK_THROWS(hybrid::unseal(encode(smallOrder), sealing));
    }

    {
        Bytes corrupted = envelope;
        corrupted[corrupted.size() - 1] ^= 0x01;
        CHECK_THROWS(hybrid::unseal(corrupted, sealing));
    }
    {
        nlohmann::json tampered = decode(envelope);
        Bytes ephemeral = bytesOf(tampered.at("eph"));
        ephemeral[0] ^= 0x01;
        tampered["eph"] = nlohmann::json::binary(ephemeral);
        CHECK_THROWS(hybrid::unseal(encode(tampered), sealing));
    }
    {
        nlohmann::json tampered = decode(envelope);
        Bytes kemCiphertext = bytesOf(tampered.at("kem"));
        kemCiphertext[0] ^= 0x01;
        tampered["kem"] = nlohmann::json::binary(kemCiphertext);
        CHECK_THROWS(hybrid::unseal(encode(tampered), sealing));
    }
    {
        nlohmann::json tampered = decode(envelope);
        Bytes nonce = bytesOf(tampered.at("n"));
        nonce[0] ^= 0x01;
        tampered["n"] = nlohmann::json::binary(nonce);
        CHECK_THROWS(hybrid::unseal(encode(tampered), sealing));
    }
    {
        nlohmann::json tampered = decode(envelope);
        Bytes otherKid = kid;
        otherKid[4] ^= 0x01;
        tampered["kid"] = nlohmann::json::binary(otherKid);
        CHECK_THROWS(hybrid::unseal(encode(tampered), sealing));
        tampered["kid"] = nlohmann::json::binary(Bytes{});
        CHECK_THROWS(hybrid::unseal(encode(tampered), sealing));
        tampered.erase("kid");
        CHECK_THROWS(hybrid::unseal(encode(tampered), sealing));
        CHECK_THROWS(hybrid::sealedKid(encode(tampered)));
    }
    {
        nlohmann::json wrongVersion = decode(envelope);
        wrongVersion["v"] = hybrid::kFrameVersion + 1;
        CHECK_THROWS(hybrid::unseal(encode(wrongVersion), sealing));
    }

    const Bytes empty;
    CHECK(hybrid::unseal(hybrid::seal(empty, sealingPublic, {}), sealing).bytes() == empty);

    Bytes large(100000);
    for (std::size_t i = 0; i < large.size(); ++i) {
        large[i] = static_cast<unsigned char>(i * 7 + 3);
    }
    CHECK(hybrid::unseal(hybrid::seal(large, sealingPublic, kid), sealing).bytes() == large);

    return 0;
} catch (...) {
    return testutil::failed();
}
