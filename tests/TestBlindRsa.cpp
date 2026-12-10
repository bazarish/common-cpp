// Bazarish project (c) 2026
#include "bazarish/BlindRsa.hpp"
#include "bazarish/Bytes.hpp"

#include "TestUtil.hpp"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/x509.h>

#include <memory>
#include <string>

using namespace bazarish;
using namespace bazarish::blindrsa;

namespace {

constexpr int kShortModulusBits = 2048;

// RFC 9474 A.1, RSABSSA-SHA384-PSS-Randomized.
const std::string kP =
    "e1f4d7a34802e27c7392a3cea32a262a34dc3691bd87f3f310dc75673488930559c120fd0410194fb8a0da55bd0b8122"
    "7e843fdca6692ae80e5a5d414116d4803fca7d8c30eaaae57e44a1816ebb5c5b0606c536246c7f11985d731684150b63"
    "c9a3ad9e41b04c0b5b27cb188a692c84696b742a80d3cd00ab891f2457443dadfeba6d6daf108602be26d7071803c671"
    "05a5426838e6889d77e8474b29244cefaf418e381b312048b457d73419213063c60ee7b0d81820165864fef93523c963"
    "5c22210956e53a8d96322493ffc58d845368e2416e078e5bcb5d2fd68ae6acfa54f9627c42e84a9d3f2774017e32ebca"
    "06308a12ecc290c7cd1156dcccfb2311";
const std::string kQ =
    "c601a9caea66dc3835827b539db9df6f6f5ae77244692780cd334a006ab353c806426b60718c05245650821d39445d3a"
    "b591ed10a7339f15d83fe13f6a3dfb20b9452c6a9b42eaa62a68c970df3cadb2139f804ad8223d56108dfde30ba7d367"
    "e9b0a7a80c4fdba2fd9dde6661fc73fc2947569d2029f2870fc02d8325acf28c9afa19ecf962daa7916e21afad09eb62"
    "fe9f1cf91b77dc879b7974b490d3ebd2e95426057f35d0a3c9f45f79ac727ab81a519a8b9285932d9b2e5ccd347e59f3"
    "f32ad9ca359115e7da008ab7406707bd0e8e185a5ed8758b5ba266e8828f8d863ae133846304a2936ad7bc7c9803879d"
    "2fc4a28e69291d73dbd799f8bc238385";
const std::string kN =
    "aec4d69addc70b990ea66a5e70603b6fee27aafebd08f2d94cbe1250c556e047a928d635c3f45ee9b66d1bc628a03bac"
    "9b7c3f416fe20dabea8f3d7b4bbf7f963be335d2328d67e6c13ee4a8f955e05a3283720d3e1f139c38e43e0338ad058a"
    "9495c53377fc35be64d208f89b4aa721bf7f7d3fef837be2a80e0f8adf0bcd1eec5bb040443a2b2792fdca522a7472ae"
    "d74f31a1ebe1eebc1f408660a0543dfe2a850f106a617ec6685573702eaaa21a5640a5dcaf9b74e397fa3af18a2f1b7c"
    "03ba91a6336158de420d63188ee143866ee415735d155b7c2d854d795b7bc236cffd71542df34234221a0413e142d8c6"
    "1355cc44d45bda94204974557ac2704cd8b593f035a5724b1adf442e78c542cd4414fce6f1298182fb6d8e53cef1adfd"
    "2e90e1e4deec52999bdc6c29144e8d52a125232c8c6d75c706ea3cc06841c7bda33568c63a6c03817f722b50fcf89823"
    "7d788a4400869e44d90a3020923dc646388abcc914315215fcd1bae11b1c751fd52443aac8f601087d8d42737c18a3fa"
    "11ecd4131ecae017ae0a14acfc4ef85b83c19fed33cfd1cd629da2c4c09e222b398e18d822f77bb378dea3cb360b605e"
    "5aa58b20edc29d000a66bd177c682a17e7eb12a63ef7c2e4183e0d898f3d6bf567ba8ae84f84f1d23bf8b8e261c3729e"
    "2fa6d07b832e07cddd1d14f55325c6f924267957121902dc19b3b32948bdead5";
const std::string kE =
    "010001";
const std::string kD =
    "0d43242aefe1fb2c13fbc66e20b678c4336d20b1808c558b6e62ad16a287077180b177e1f01b12f9c6cd6c52630257cc"
    "ef26a45135a990928773f3bd2fc01a313f1dac97a51cec71cb1fd7efc7adffdeb05f1fb04812c924ed7f4a8269925dad"
    "88bd7dcfbc4ef01020ebfc60cb3e04c54f981fdbd273e69a8a58b8ceb7c2d83fbcbd6f784d052201b88a9848186f2a45"
    "c0d2826870733e6fd9aa46983e0a6e82e35ca20a439c5ee7b502a9062e1066493bdadf8b49eb30d9558ed85abc7afb29"
    "b3c9bc644199654a4676681af4babcea4e6f71fe4565c9c1b85d9985b84ec1abf1a820a9bbebee0df1398aae2c85ab58"
    "0a9f13e7743afd3108eb32100b870648fa6bc17e8abac4d3c99246b1f0ea9f7f93a5dd5458c56d9f3f81ff2216b3c368"
    "0a13591673c43194d8e6fc93fc1e37ce2986bd628ac48088bc723d8fbe293861ca7a9f4a73e9fa63b1b6d0074f5dea2a"
    "624c5249ff3ad811b6255b299d6bc5451ba7477f19c5a0db690c3e6476398b1483d10314afd38bbaf6e2fbdbcd62c3ca"
    "9797a420ca6034ec0a83360a3ee2adf4b9d4ba29731d131b099a38d6a23cc463db754603211260e99d19affc902c915d"
    "7854554aabf608e3ac52c19b8aa26ae042249b17b2d29669b5c859103ee53ef9bdc73ba3c6b537d5c34b6d8f034671d7"
    "f3a8a6966cc4543df223565343154140fd7391c7e7be03e241f4ecfeb877a051";
const std::string kMsg =
    "8f3dc6fb8c4a02f4d6352edf0907822c1210a9b32f9bdda4c45a698c80023aa6b59f8cfec5fdbb36331372ebefedae7d";
const std::string kPreparedMsg =
    "8417e699b219d583fb6216ae0c53ca0e9723442d02f1d1a34295527e7d929e8b8f3dc6fb8c4a02f4d6352edf0907822c"
    "1210a9b32f9bdda4c45a698c80023aa6b59f8cfec5fdbb36331372ebefedae7d";
const std::string kInv =
    "80682c48982407b489d53d1261b19ec8627d02b8cda5336750b8cee332ae260de57b02d72609c1e0e9f28e2040fc65b6"
    "f02d56dbd6aa9af8fde656f70495dfb723ba01173d4707a12fddac628ca29f3e32340bd8f7ddb557cf819f6b01e445ad"
    "96f874ba235584ee71f6581f62d4f43bf03f910f6510deb85e8ef06c7f09d9794a008be7ff2529f0ebb69decef646387"
    "dc767b74939265fec0223aa6d84d2a8a1cc912d5ca25b4e144ab8f6ba054b54910176d5737a2cff011da431bd5f2a0d2"
    "d66b9e70b39f4b050e45c0d9c16f02deda9ddf2d00f3e4b01037d7029cd49c2d46a8e1fc2c0c17520af1f4b5e25ba396"
    "afc4cd60c494a4c426448b35b49635b337cfb08e7c22a39b256dd032c00adddafb51a627f99a0e1704170ac1f1912e49"
    "d9db10ec04c19c58f420212973e0cb329524223a6aa56c7937c5dffdb5d966b6cd4cbc26f3201dd25c80960a1a111b32"
    "947bb78973d269fac7f5186530930ed19f68507540eed9e1bab8b00f00d8ca09b3f099aae46180e04e3584bd7ca054df"
    "18a1504b89d1d1675d0966c4ae1407be325cdf623cf13ff13e4a28b594d59e3eadbadf6136eee7a59d6a444c9eb4e219"
    "8e8a974f27a39eb63af2c9af3870488b8adaad444674f512133ad80b9220e09158521614f1faadfe8505ef57b7df6813"
    "048603f0dd04f4280177a11380fbfc861dbcbd7418d62155248dad5fdec0991f";
const std::string kBlindedMsg =
    "aa3ee045138d874669685ffaef962c7694a9450aa9b4fd6465db9b3b75a522bb921c4c0fdcdfae9667593255099cff51"
    "f5d3fd65e8ffb9d3b3036252a6b51b6edfb3f40382b2bbf34c0055e4cbcc422850e586d84f190cd449af11dc65545f5f"
    "e26fd89796eb87da4bda0c545f397cddfeeb56f06e28135ec74fd477949e7677f6f36cfae8fd5c1c5898b03b9c244cf6"
    "d1a4fb7ad1cb43aff5e80cb462fac541e72f67f0a50f1843d1759edfaae92d1a916d3f0efaf4d650db416c3bf8abdb54"
    "14a78cebc97de676723cb119e77aea489f2bbf530c440ebc5a75dccd3ebf5a412a5f346badd61bee588e5917bdcce9dc"
    "33c882e39826951b0b8276c6203971947072b726e935816056ff5cb11a71ca2946478584126bb877acdf87255f26e6cc"
    "a4e0878801307485d3b7bb89b289551a8b65a7a6b93db010423d1406e149c87731910306e5e410b41d4da3234624e74f"
    "92845183e323cf7eb244f212a695f8856c675fbc3a021ce649e22c6f0d053a9d238841cf3afdc2739f99672a419ae13c"
    "17f1f8a3bc302ec2e7b98e8c353898b7150ad8877ec841ea6e4b288064c254fefd0d049c3ad196bf7ffa535e74585d01"
    "20ce728036ed500942fbd5e6332c298f1ffebe9ff60c1e117b274cf0cb9d70c36ee4891528996ec1ed0b178e9f3c0c0e"
    "6120885f39e8ccaadbb20f3196378c07b1ff22d10049d3039a7a92fe7efdd95d";
const std::string kBlindSig =
    "3f4a79eacd4445fca628a310d41e12fcd813c4d43aa4ef2b81226953248d6d00adfee6b79cb88bfa1f99270369fd063c"
    "023e5ed546719b0b2d143dd1bca46b0e0e615fe5c63d95c5a6b873b8b50bc52487354e69c3dfbf416e7aca18d5842c89"
    "b676efdd38087008fa5a810161fcdec26f20ccf2f1e6ab0f9d2bb93e051cb9e86a9b28c5bb62fd5f5391379f887c0f70"
    "6a08bcc3b9e7506aaf02485d688198f5e22eefdf837b2dd919320b17482c5cc54271b4ccb41d267629b3f844fd63750b"
    "01f5276c79e33718bb561a152acb2eb36d8be75bce05c9d1b94eb609106f38226fb2e0f5cd5c5c39c59dda166862de49"
    "8b8d92f6bcb41af433d65a2ac23da87f39764cb64e79e74a8f4ce4dd567480d967cefac46b6e9c06434c371563583435"
    "7edd2ce6f105eea854ac126ccfa3de2aac5607565a4e5efaac5eed491c335f6fc97e6eb7e9cea3e12de38dfb315220c0"
    "a3f84536abb2fdd722813e083feda010391ac3d8fd1cd9212b5d94e634e69ebcc800c4d5c4c1091c64afc37acf563c7f"
    "c0a6e4c082bc55544f50a7971f3fb97d5853d72c3af34ffd5ce123998be5360d1059820c66a81e1ee6d9c1803b5b62af"
    "6bc877526df255b6d1d835d8c840bebbcd6cc0ee910f17da37caf8488afbc08397a1941fcc79e76a5888a95b3d5405e1"
    "3f737bea5c78d716a48eb9dc0aec8de39c4b45c6914ad4a8185969f70b1adf46";
const std::string kSig =
    "191e941c57510e22d29afad257de5ca436d2316221fe870c7cb75205a6c071c2735aed0bc24c37f3d5bd960ab97a829a"
    "508f966bbaed7a82645e65eadaf24ab5e6d9421392c5b15b7f9b640d34fec512846a3100b80f75ef51064602118c1a77"
    "d28d938f6efc22041d60159a518d3de7c4d840c9c68109672d743d299d8d2577ef60c19ab463c716b3fa75fa56f57353"
    "49d414a44df12bf0dd44aa3e10822a651ed4cb0eb6f47c9bd0ef14a034a7ac2451e30434d513eb22e68b7587a8de9b4e"
    "63a059d05c8b22c7c51e2cfee2d8bef511412e93c859a13726d87c57d1bc4c2e68ab121562f839c3a3d233e87ed63c69"
    "b7e57525367753fbebcc2a9805a2802659f5888b2c69115bf865559f10d906c09d048a0d71bfee4b33857393ec2b69e4"
    "51433496d02c9a7910abb954317720bbde9e69108eafc3e90bad3d5ca4066d7b1e49013fa04e948104a1dd82b12509ec"
    "b146e948c54bd8bfb5e6d18127cd1f7a93c3cf9f2d869d5a78878c03fe808a0d799e910be6f26d18db61c485b303631d"
    "3568368fc41986d08a95ea6ac0592240c19d7b22416b9c82ae6241e211dd5610d0baaa9823158f9c32b66318f5529491"
    "b7eeadcaa71898a63bac9d95f4aa548d5e97568d744fc429104e32edd9c87519892a198a30d333d427739ffb9607b092"
    "e910ae37771abf2adb9f63bc058bf58062ad456cb934679795bbdfcdfad5e0f2";

struct BnDeleter {
    void operator()(BIGNUM* const value) const { BN_free(value); }
};
using Bignum = std::unique_ptr<BIGNUM, BnDeleter>;

Bignum bignumOf(const std::string& hex)
{
    const Bytes bytes = fromHex(hex);
    Bignum value(BN_bin2bn(bytes.data(), static_cast<int>(bytes.size()), nullptr));
    CHECK(value != nullptr);
    return value;
}

SecretBytes vectorKeyDer()
{
    const Bignum n = bignumOf(kN);
    const Bignum e = bignumOf(kE);
    const Bignum d = bignumOf(kD);
    const Bignum p = bignumOf(kP);
    const Bignum q = bignumOf(kQ);
    BN_CTX* const context = BN_CTX_new();
    CHECK(context != nullptr);
    const Bignum one(BN_new());
    const Bignum pMinusOne(BN_new());
    const Bignum qMinusOne(BN_new());
    const Bignum dP(BN_new());
    const Bignum dQ(BN_new());
    const Bignum qInverse(BN_new());
    CHECK(BN_one(one.get()) == 1);
    CHECK(BN_sub(pMinusOne.get(), p.get(), one.get()) == 1);
    CHECK(BN_sub(qMinusOne.get(), q.get(), one.get()) == 1);
    CHECK(BN_mod(dP.get(), d.get(), pMinusOne.get(), context) == 1);
    CHECK(BN_mod(dQ.get(), d.get(), qMinusOne.get(), context) == 1);
    CHECK(BN_mod_inverse(qInverse.get(), q.get(), p.get(), context) != nullptr);
    BN_CTX_free(context);

    OSSL_PARAM_BLD* const builder = OSSL_PARAM_BLD_new();
    CHECK(builder != nullptr);
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_N, n.get()) == 1);
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_E, e.get()) == 1);
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_D, d.get()) == 1);
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_FACTOR1, p.get()) == 1);
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_FACTOR2, q.get()) == 1);
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_EXPONENT1, dP.get()) == 1);
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_EXPONENT2, dQ.get()) == 1);
    CHECK(OSSL_PARAM_BLD_push_BN(builder, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, qInverse.get()) == 1);
    OSSL_PARAM* const params = OSSL_PARAM_BLD_to_param(builder);
    OSSL_PARAM_BLD_free(builder);
    CHECK(params != nullptr);

    EVP_PKEY_CTX* const factory = EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr);
    CHECK(factory != nullptr);
    EVP_PKEY* key = nullptr;
    CHECK(EVP_PKEY_fromdata_init(factory) == 1);
    CHECK(EVP_PKEY_fromdata(factory, &key, EVP_PKEY_KEYPAIR, params) == 1);
    EVP_PKEY_CTX_free(factory);
    OSSL_PARAM_free(params);

    const int length = i2d_PrivateKey(key, nullptr);
    CHECK(length > 0);
    SecretBytes der(static_cast<std::size_t>(length));
    unsigned char* cursor = der.data();
    CHECK(i2d_PrivateKey(key, &cursor) == length);
    EVP_PKEY_free(key);
    return der;
}

Bytes shortKeyPublicDer()
{
    EVP_PKEY* const key = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", static_cast<std::size_t>(kShortModulusBits));
    CHECK(key != nullptr);
    unsigned char* encoded = nullptr;
    const int length = i2d_PUBKEY(key, &encoded);
    CHECK(length > 0);
    const Bytes der(encoded, encoded + length);
    OPENSSL_free(encoded);
    EVP_PKEY_free(key);
    return der;
}

void checkVector()
{
    const SigningKey signer = SigningKey::fromPrivateDer(vectorKeyDer());
    const PublicKey key = signer.publicKey();

    CHECK(blindSign(signer, fromHex(kBlindedMsg)) == fromHex(kBlindSig));

    Blinded blinded;
    blinded.prepared = fromHex(kPreparedMsg);
    blinded.message = fromHex(kBlindedMsg);
    blinded.inverse = SecretBytes(fromHex(kInv));
    CHECK(finalize(key, blinded, fromHex(kBlindSig)) == fromHex(kSig));
    CHECK(verify(key, fromHex(kPreparedMsg), fromHex(kSig)));

    const ByteView message = messageOf(blinded.prepared);
    CHECK(Bytes(message.begin(), message.end()) == fromHex(kMsg));
}

void checkRoundTrip()
{
    const SigningKey signer = SigningKey::generate();
    const PublicKey key = PublicKey::fromDer(signer.publicKey().der());
    const Bytes token = randomBytes(kPrefixBytes);

    const Blinded blinded = blind(key, token);
    CHECK(blinded.message.size() == kModulusBytes);
    CHECK(blinded.prepared.size() == kPrefixBytes + token.size());
    const ByteView carried = messageOf(blinded.prepared);
    CHECK(Bytes(carried.begin(), carried.end()) == token);

    const Bytes blindSignature = blindSign(signer, blinded.message);
    const Bytes signature = finalize(key, blinded, blindSignature);
    CHECK(verify(key, blinded.prepared, signature));
    CHECK(signature != blindSignature);

    const Blinded again = blind(key, token);
    CHECK(again.message != blinded.message);
    CHECK(again.prepared != blinded.prepared);

    Bytes tamperedPrepared = blinded.prepared;
    tamperedPrepared.back() ^= 0x01;
    CHECK(!verify(key, tamperedPrepared, signature));
    Bytes tamperedSignature = signature;
    tamperedSignature.back() ^= 0x01;
    CHECK(!verify(key, blinded.prepared, tamperedSignature));
    CHECK(!verify(key, blinded.prepared, Bytes(signature.begin(), signature.end() - 1)));

    Bytes tamperedBlindSignature = blindSignature;
    tamperedBlindSignature.back() ^= 0x01;
    CHECK_THROWS(finalize(key, blinded, tamperedBlindSignature));
    CHECK_THROWS(finalize(key, again, blindSignature));
    CHECK_THROWS(finalize(key, blinded, Bytes(blindSignature.begin(), blindSignature.end() - 1)));

    const SigningKey stranger = SigningKey::generate();
    CHECK(!verify(stranger.publicKey(), blinded.prepared, signature));
    CHECK_THROWS(finalize(stranger.publicKey(), blinded, blindSignature));

    CHECK_THROWS(blindSign(signer, Bytes(kModulusBytes, 0xff)));
    CHECK_THROWS(blindSign(signer, Bytes(kModulusBytes - 1, 0x01)));

    const SigningKey restored = SigningKey::fromPrivateDer(signer.privateDer());
    CHECK(restored.publicKey().der() == key.der());
    CHECK(blindSign(restored, blinded.message) == blindSignature);
}

void checkKeys()
{
    CHECK_THROWS(PublicKey::fromDer(shortKeyPublicDer()));
    const SigningKey signer = SigningKey::generate();
    Bytes padded = signer.publicKey().der();
    padded.push_back(0);
    CHECK_THROWS(PublicKey::fromDer(padded));
    CHECK_THROWS(SigningKey::fromPrivateDer(SecretBytes(Bytes{0x30, 0x00})));
    CHECK_THROWS(messageOf(Bytes(kPrefixBytes - 1, 0)));
}

}  // namespace

int main()
try {
    checkVector();
    checkRoundTrip();
    checkKeys();
    return 0;
} catch (...) {
    return testutil::failed();
}
