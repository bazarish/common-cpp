# Bazarish project (c) 2026
cmake_minimum_required(VERSION 3.20)
project(bazarish-common CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# ML-DSA and ML-KEM arrived in OpenSSL 3.5.
find_package(OpenSSL 3.5 REQUIRED)
find_package(ZLIB REQUIRED)
find_package(Threads REQUIRED)

set(BAZARISH_SANITIZE "" CACHE STRING "Build with a sanitizer: address,undefined | thread")
if(BAZARISH_SANITIZE)
    # Under a sanitizer GCC raises maybe-uninitialized inside libstdc++ headers.
    set(BAZARISH_SANITIZE_COMPILE -fsanitize=${BAZARISH_SANITIZE} -fno-omit-frame-pointer -g1
        -Wno-error=maybe-uninitialized)
    if(BAZARISH_SANITIZE STREQUAL "thread")
        # GCC warns that TSan does not model atomic_thread_fence, which libstdc++ and Asio use.
        list(APPEND BAZARISH_SANITIZE_COMPILE -Wno-tsan)
    endif()
    add_compile_options(${BAZARISH_SANITIZE_COMPILE})
    add_link_options(-fsanitize=${BAZARISH_SANITIZE})
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/I2pdBazarish.cmake)
include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/GitVersion.cmake)

option(BAZARISH_WITH_CLIENT "Build the client core library" ON)
option(BAZARISH_WITH_CATALOG_NODE "Build the catalog node library" ${PROJECT_IS_TOP_LEVEL})
option(BAZARISH_WITH_CHROME_TLS "Build the Chrome-like TLS of the link to a gateway" OFF)
if(BAZARISH_WITH_CHROME_TLS)
    include(${CMAKE_CURRENT_SOURCE_DIR}/cmake/BoringSslBazarish.cmake)
endif()

add_library(bazarish_common STATIC
    src/Auth.cpp
    src/Bytes.cpp
    src/SecretBytes.cpp
    src/AccountKind.cpp
    src/Crypto.cpp
    src/BlindRsa.cpp
    src/Catalog.cpp
    src/CatalogWire.cpp
    src/MerkleLog.cpp
    src/RegistryBox.cpp
    src/RegistryAnchors.cpp
    src/RegistryChannel.cpp
    src/RegistryCodec.cpp
    src/RegistryRules.cpp
    src/RegistryTypes.cpp
    src/RegistryCbor.cpp
    src/RegistryKeys.cpp
    src/RegistryReader.cpp
    src/RegistryWallet.cpp
    src/SparseMerkle.cpp
    src/Hybrid.cpp
    src/Epochs.cpp
    src/Tunnel.cpp
    src/SealedPeer.cpp
    src/Certificates.cpp
    src/Devices.cpp
    src/SignedDocument.cpp
    src/Pass.cpp
    src/Padding.cpp
    src/JsonRead.cpp
    src/ConfigFile.cpp
    src/PrivateFile.cpp
    src/WebAssets.cpp
    src/Errors.cpp
    src/FederationFrame.cpp
    src/KeyedSeal.cpp
    src/Address.cpp
    src/Argon2.cpp
    src/I2pAddress.cpp
    src/Sam.cpp
    src/DeviceSleep.cpp
    src/SleepProofClock.cpp
    src/I2p.cpp
    src/RouterStatusJson.cpp
    src/I2pGateway.cpp
    src/I2pSam.cpp
    src/DeliveryEnvelope.cpp
    src/Descriptor.cpp
    src/Percent.cpp
    src/ServerDescriptor.cpp
    src/PairLink.cpp
    src/ManageLink.cpp
    src/Resolve.cpp
    src/ResolvePuzzle.cpp
    src/I2pHttp.cpp
    src/Reactions.cpp
    src/PlainText.cpp
    src/Log.cpp
    src/ReseedSu3.cpp
    src/HttpClient.cpp
    src/GatewayProtocol.cpp
    src/GatewayChannel.cpp
    src/TrafficShape.cpp
    src/GatewayStreamBook.cpp
    src/RawPathChooser.cpp
    src/HttpServer.cpp
    src/WebSocketClient.cpp
    src/DnsMessage.cpp
    src/HostCache.cpp
    src/HostLookup.cpp
    src/Zip.cpp
    src/Hmac.cpp
    src/Portal.cpp
    src/PortalSession.cpp
    src/LoginChallenge.cpp
    src/Tls.cpp
    src/TlsContext.cpp
)
add_library(Bazarish::Common ALIAS bazarish_common)

target_include_directories(bazarish_common
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include
)
target_include_directories(bazarish_common SYSTEM
    PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/third_party
)
target_link_libraries(bazarish_common PUBLIC OpenSSL::Crypto OpenSSL::SSL ZLIB::ZLIB)
if(BAZARISH_WITH_CHROME_TLS)
    target_link_libraries(bazarish_common PRIVATE bazarish_gateway_tls)
    target_compile_definitions(bazarish_common PRIVATE BAZARISH_CHROME_TLS)
endif()
if(WIN32)
    target_link_libraries(bazarish_common PUBLIC ws2_32)
endif()
if(NOT WIN32)
    # A server-side front over POSIX sockets; Windows is a client-only target.
    target_sources(bazarish_common PRIVATE src/I2pFront.cpp)
endif()
if(ANDROID)
    # The app's minimum SDK has android_res_nquery; the NDK target level here is lower.
    set_source_files_properties(src/HostLookup.cpp PROPERTIES
        COMPILE_DEFINITIONS __ANDROID_UNAVAILABLE_SYMBOLS_ARE_WEAK__)
    target_link_libraries(bazarish_common PUBLIC android)
endif()
target_compile_options(bazarish_common PRIVATE -Wall -Wextra -Werror)
if(BAZARISH_SANITIZE)
    target_compile_options(bazarish_common INTERFACE ${BAZARISH_SANITIZE_COMPILE})
    target_link_options(bazarish_common INTERFACE -fsanitize=${BAZARISH_SANITIZE})
endif()

# GCC 14 pairs Asio's inlined coroutine frame with plain delete: a false positive, silenced here.
set_source_files_properties(src/HttpServer.cpp src/HttpClient.cpp PROPERTIES
    COMPILE_OPTIONS -Wno-mismatched-new-delete)

# i2pd and Boost headers arrive as SYSTEM through Bazarish::I2pd, out of -Werror.
target_sources(bazarish_common PRIVATE src/I2pEmbedded.cpp src/I2pdConf.cpp src/I2pTorrents.cpp src/SamTorrents.cpp src/GatewayTorrentHost.cpp src/I2pTorrentPool.cpp)
target_link_libraries(bazarish_common PUBLIC Bazarish::I2pd Bazarish::I2pdTorrents)
add_executable(i2p_smoke tests/I2pSmoke.cpp)
target_link_libraries(i2p_smoke PRIVATE bazarish_common)
target_compile_options(i2p_smoke PRIVATE -Wall -Wextra)

enable_testing()

function(bazarish_add_test name)
    add_executable(${name} tests/${name}.cpp)
    target_link_libraries(${name} PRIVATE bazarish_common)
    target_include_directories(${name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
    target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
    add_test(NAME ${name} COMMAND ${name})
endfunction()

bazarish_add_test(TestAuth)
bazarish_add_test(TestBytes)
bazarish_add_test(TestSecretBytes)
bazarish_add_test(TestPrivateFile)
bazarish_add_test(TestCarryReturn)
bazarish_add_test(TestCrypto)
bazarish_add_test(TestBlindRsa)
bazarish_add_test(TestRegistryCbor)
bazarish_add_test(TestRegistryKeys)
bazarish_add_test(TestMerkleLog)
bazarish_add_test(TestSparseMerkle)
bazarish_add_test(TestRegistryBox)
bazarish_add_test(TestCatalog)
bazarish_add_test(TestCatalogWire)
bazarish_add_test(TestTls)
bazarish_add_test(TestHybrid)
bazarish_add_test(TestTunnel)
bazarish_add_test(TestSealedPeer)
bazarish_add_test(TestReseedSu3)
bazarish_add_test(TestReseedRejected)
bazarish_add_test(TestLeaseSetUnsigned)
bazarish_add_test(TestCertificates)
bazarish_add_test(TestDevices)
bazarish_add_test(TestPass)
bazarish_add_test(TestPadding)
bazarish_add_test(TestJsonRead)
bazarish_add_test(TestFileName)
bazarish_add_test(TestPortalSession)
bazarish_add_test(TestGatewayChannel)
bazarish_add_test(TestMediaPacing)
bazarish_add_test(TestTrafficShape)
bazarish_add_test(TestSocketKeepalive)
bazarish_add_test(TestDeviceSleep)
bazarish_add_test(TestKeyedSeal)
bazarish_add_test(TestHttpServer)
bazarish_add_test(TestEmbeddedRouter)
bazarish_add_test(TestI2pdConf)
bazarish_add_test(TestI2pLogging)
bazarish_add_test(TestDestinationDetail)
bazarish_add_test(TestErrors)
bazarish_add_test(TestAddress)
bazarish_add_test(TestResolvePuzzle)
bazarish_add_test(TestI2pAddress)
bazarish_add_test(TestI2pDelegation)
bazarish_add_test(TestI2pKeyBlob)

bazarish_add_test(TestDescriptor)
bazarish_add_test(TestServerDescriptor)
bazarish_add_test(TestPairLink)
bazarish_add_test(TestLinks)
bazarish_add_test(TestResolve)
bazarish_add_test(TestLog)
bazarish_add_test(TestHttpClient)
bazarish_add_test(TestGatewayProtocol)
bazarish_add_test(TestGatewayTorrentHost)
bazarish_add_test(TestSequentialHead)
bazarish_add_test(TestLostRequests)
target_include_directories(TestGatewayTorrentHost PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
bazarish_add_test(TestGatewayEarlyStatus)
bazarish_add_test(TestGatewayLeaseSetRefresh)
bazarish_add_test(TestGatewayRepoint)
bazarish_add_test(TestGatewayReattach)
bazarish_add_test(TestGatewayDialStop)
bazarish_add_test(TestEndpointWait)
bazarish_add_test(TestGatewayHelloClose)
bazarish_add_test(TestGatewayNetworkLoss)
bazarish_add_test(TestGatewayReadiness)
bazarish_add_test(TestGatewayStreamBook)
bazarish_add_test(TestGatewayStreamWrites)
bazarish_add_test(TestGatewayFarClose)
bazarish_add_test(TestRawPathChooser)
bazarish_add_test(TestWebSocket)
bazarish_add_test(TestWebSocketClient)
bazarish_add_test(TestDnsMessage)
bazarish_add_test(TestHostCache)
bazarish_add_test(TestLoginChallenge)
bazarish_add_test(TestConfigFile)
bazarish_add_test(TestWebAssets)
if(BAZARISH_WITH_CHROME_TLS)
    bazarish_add_test(TestChromeTls)
endif()

# These fake the far end over POSIX sockets; Windows is a client-only target.
if(NOT WIN32)
    bazarish_add_test(TestFederationFrame)
    bazarish_add_test(TestSam)
    bazarish_add_test(TestI2pHttp)
    if(BAZARISH_WITH_CHROME_TLS)
        bazarish_add_test(TestWebSocketTlsDuplex)
    endif()
    bazarish_add_test(TestBrowserHeaders)
endif()

if(BAZARISH_WITH_CLIENT)
    # SQLCipher exports SQLite's symbols: nothing here may link plain libsqlite3 beside it.
    find_library(SQLCIPHER_LIBRARY NAMES sqlcipher REQUIRED)
    find_path(SQLCIPHER_INCLUDE_DIR NAMES sqlcipher/sqlite3.h REQUIRED)
    find_library(OPUS_LIBRARY NAMES opus REQUIRED)
    find_path(OPUS_INCLUDE_DIR NAMES opus/opus.h REQUIRED)

    add_library(bazarish_client STATIC
        client/AccountDb.cpp
        client/AccountKey.cpp
        client/AccountManager.cpp
        client/ApiClient.cpp
        client/AudioCodec.cpp
        client/Authorship.cpp
        client/BotMenu.cpp
        client/Stories.cpp
        client/MediaStore.cpp
        client/Mp4Faststart.cpp
        client/Seeder.cpp
        client/LoginSigner.cpp
        client/CallMedia.cpp
        client/PlayoutBuffer.cpp
        client/CatalogSearch.cpp
        client/Client.cpp
        client/FailureCause.cpp
        client/FederationFetch.cpp
        client/FileVault.cpp
        client/FileTransfer.cpp
        client/DevicePairing.cpp
        client/EpochRing.cpp
        client/I2pKeys.cpp
        client/GatewayAddress.cpp
        client/I2pRouter.cpp
        client/Invite.cpp
        client/KeyedDatabase.cpp
        client/Mentions.cpp
        client/Errands.cpp
        client/OutboundCourier.cpp
        client/OutboundLeases.cpp
        client/OverviewWatch.cpp
        client/Presence.cpp
        client/PresenceSeed.cpp
        client/Session.cpp
        client/SessionAliases.cpp
        client/SessionErrands.cpp
        client/SocksProxy.cpp
        client/TranscriptDb.cpp
        client/TorrentBuild.cpp
        client/TorrentShelf.cpp
        client/TranscriptIngest.cpp
        client/WarmDestPool.cpp
        client/WireLog.cpp
    )
    add_library(Bazarish::Client ALIAS bazarish_client)
    # Both front-ends include these headers by bare name.
    target_include_directories(bazarish_client PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/client)
    target_include_directories(bazarish_client PRIVATE
        ${SQLCIPHER_INCLUDE_DIR} ${OPUS_INCLUDE_DIR})
    # A static SQLCipher needs libcrypto after it on the link line.
    target_link_libraries(bazarish_client PUBLIC bazarish_common Threads::Threads
        ${SQLCIPHER_LIBRARY} OpenSSL::Crypto)
    target_link_libraries(bazarish_client PRIVATE ${OPUS_LIBRARY})
    target_compile_options(bazarish_client PRIVATE -Wall -Wextra -Werror)
    # libc++ before 20 keeps std::jthread and std::stop_token behind this switch.
    if(ANDROID OR APPLE)
        target_compile_options(bazarish_common PUBLIC -fexperimental-library)
        target_link_options(bazarish_common PUBLIC -fexperimental-library)
    endif()

    function(bazarish_client_add_test name)
        add_executable(${name} client/tests/${name}.cpp)
        target_link_libraries(${name} PRIVATE bazarish_client)
        target_include_directories(${name} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests
            ${SQLCIPHER_INCLUDE_DIR})
        target_compile_options(${name} PRIVATE -Wall -Wextra -Werror)
        add_test(NAME ${name} COMMAND ${name})
    endfunction()

    bazarish_client_add_test(TestAccount)
    bazarish_client_add_test(TestAccountKey)
    bazarish_client_add_test(TestI2pTransportChoice)
    bazarish_client_add_test(TestWarmDestPool)
if(NOT WIN32)
    # Its fakes are a socketpair and SIGPIPE, which MinGW does not carry.
    bazarish_client_add_test(TestDevicePairing)
endif()
    bazarish_client_add_test(TestAuthorship)
    bazarish_client_add_test(TestBotMenu)
    bazarish_client_add_test(TestStories)
    bazarish_client_add_test(TestFileVault)
    bazarish_client_add_test(TestMediaStore)
    bazarish_client_add_test(TestApiClient)
    bazarish_client_add_test(TestLinkFailure)
    bazarish_client_add_test(TestCallMedia)
    bazarish_client_add_test(TestPlayoutBuffer)
    target_sources(TestCallMedia PRIVATE client/tests/AudioDoubles.cpp)
    bazarish_client_add_test(TestCallWindow)
    bazarish_client_add_test(TestClient)
    bazarish_client_add_test(TestOverviewWatch)
    bazarish_client_add_test(TestPresence)
    bazarish_client_add_test(TestPresenceSeed)
    bazarish_client_add_test(TestTorrentBuild)
    bazarish_client_add_test(TestTorrentShelf)
    bazarish_client_add_test(TestStoredTorrents)
    bazarish_client_add_test(TestPresenceGateway)
    bazarish_client_add_test(TestPresenceDests)
    bazarish_client_add_test(TestTranscriptCore)
    bazarish_client_add_test(TestTranscriptIngest)

    add_executable(registry_smoke client/tests/RegistrySmoke.cpp)
    target_link_libraries(registry_smoke PRIVATE bazarish_client)
    target_compile_options(registry_smoke PRIVATE -Wall -Wextra -Werror)
    add_executable(torrent_smoke client/tests/TorrentSmoke.cpp)
    target_link_libraries(torrent_smoke PRIVATE bazarish_client)
    bazarish_client_add_test(TestClientFacade)
    bazarish_client_add_test(TestGatewayAddress)
    bazarish_client_add_test(TestI2pKeys)
    bazarish_client_add_test(TestI2pProxy)
    bazarish_client_add_test(TestProxyGate)
    bazarish_client_add_test(TestI2pReseed)
    bazarish_client_add_test(TestInvite)
    bazarish_client_add_test(TestAliasWork)
    bazarish_client_add_test(TestLogin)
    bazarish_client_add_test(TestErrands)
    bazarish_client_add_test(TestOutboundCourier)
    bazarish_client_add_test(TestEpochRing)
    bazarish_client_add_test(TestSocksProxy)
    bazarish_client_add_test(TestDeliveryPass)
    bazarish_client_add_test(TestFederationFetch)
    bazarish_client_add_test(TestAnswerKinds)
    bazarish_client_add_test(TestLongRestore)
    bazarish_client_add_test(TestWireLog)
    bazarish_client_add_test(TestSessionSchedule)
    bazarish_client_add_test(TestCatalogSearch)
endif()

add_library(bazarish_test_util INTERFACE)
target_include_directories(bazarish_test_util INTERFACE ${CMAKE_CURRENT_SOURCE_DIR}/tests)
target_link_libraries(bazarish_test_util INTERFACE bazarish_common)

if(BAZARISH_WITH_CATALOG_NODE)
    # The system SQLCipher carries FTS5; the client's static one does not, and the client needs none.
    find_library(CATALOG_SQLCIPHER_LIBRARY NAMES sqlcipher REQUIRED)
    find_path(CATALOG_SQLCIPHER_INCLUDE_DIR NAMES sqlcipher/sqlite3.h REQUIRED)
    find_package(ICU REQUIRED COMPONENTS i18n uc data)
    add_library(bazarish_catalog_node STATIC src/CatalogStore.cpp src/CatalogNode.cpp)
    target_include_directories(bazarish_catalog_node PRIVATE ${CATALOG_SQLCIPHER_INCLUDE_DIR})
    target_link_libraries(bazarish_catalog_node PUBLIC bazarish_common ${CATALOG_SQLCIPHER_LIBRARY} OpenSSL::Crypto
        ICU::i18n ICU::uc ICU::data)
    target_compile_options(bazarish_catalog_node PRIVATE -Wall -Wextra -Werror)
    add_executable(TestCatalogStore tests/TestCatalogStore.cpp)
    target_link_libraries(TestCatalogStore PRIVATE bazarish_catalog_node bazarish_test_util)
    add_test(NAME TestCatalogStore COMMAND TestCatalogStore)
    add_executable(TestCatalogNode tests/TestCatalogNode.cpp)
    target_link_libraries(TestCatalogNode PRIVATE bazarish_catalog_node bazarish_test_util)
    add_test(NAME TestCatalogNode COMMAND TestCatalogNode)
endif()
