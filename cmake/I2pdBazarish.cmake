# Bazarish project (c) 2026
# Only the i2pd router core and i18n, from the pristine upstream submodule.

set(I2PD_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/i2pd)
set(I2PD_PATCH_DIR ${CMAKE_CURRENT_SOURCE_DIR}/third_party/i2pd-patches)

if(NOT EXISTS ${I2PD_DIR}/libi2pd/api.h)
    message(FATAL_ERROR
        "i2pd submodule not initialised at ${I2PD_DIR}. "
        "Run: git submodule update --init --recursive")
endif()

find_package(Git REQUIRED)

# Each patch applies idempotently, so the submodule stays pristine in git.
file(GLOB I2PD_PATCHES ${I2PD_PATCH_DIR}/*.patch)
list(SORT I2PD_PATCHES)
foreach(patch ${I2PD_PATCHES})
    execute_process(
        COMMAND ${GIT_EXECUTABLE} -C ${I2PD_DIR} apply --reverse --check ${patch}
        RESULT_VARIABLE _reverse_ok OUTPUT_QUIET ERROR_QUIET)
    if(NOT _reverse_ok EQUAL 0)
        execute_process(
            COMMAND ${GIT_EXECUTABLE} -C ${I2PD_DIR} apply ${patch}
            RESULT_VARIABLE _apply_rc)
        if(NOT _apply_rc EQUAL 0)
            message(FATAL_ERROR "Failed to apply i2pd patch: ${patch}")
        endif()
        message(STATUS "Applied i2pd patch: ${patch}")
    else()
        message(STATUS "i2pd patch already applied: ${patch}")
    endif()
endforeach()

# Of Boost only program_options is a library: the CMake package where there is one.
find_package(Threads REQUIRED)
find_package(Boost QUIET CONFIG COMPONENTS program_options)
if(TARGET Boost::program_options)
    set(I2PD_BOOST_PO Boost::program_options)
else()
    # No CMake config: the unversioned .so, or a versioned runtime one.
    find_library(I2PD_BOOST_PO_LIB NAMES boost_program_options)
    if(NOT I2PD_BOOST_PO_LIB)
        file(GLOB _bpo_versioned
            /usr/lib/*/libboost_program_options.so.*
            /usr/lib/libboost_program_options.so.*
            /usr/local/lib/libboost_program_options.so.*)
        if(_bpo_versioned)
            list(GET _bpo_versioned 0 I2PD_BOOST_PO_LIB)
        endif()
    endif()
    if(NOT I2PD_BOOST_PO_LIB)
        message(FATAL_ERROR
            "Boost program_options not found. Install libboost-program-options-dev.")
    endif()
    set(I2PD_BOOST_PO ${I2PD_BOOST_PO_LIB})
    message(STATUS "Boost::program_options config not found; linking ${I2PD_BOOST_PO_LIB}")
endif()

file(GLOB I2PD_CORE_SRC CONFIGURE_DEPENDS ${I2PD_DIR}/libi2pd/*.cpp)
file(GLOB I2PD_LANG_SRC CONFIGURE_DEPENDS ${I2PD_DIR}/i18n/*.cpp)

add_library(i2pd_bazarish STATIC ${I2PD_CORE_SRC} ${I2PD_LANG_SRC})
add_library(Bazarish::I2pd ALIAS i2pd_bazarish)

# The pin is a patched upstream commit, so the version names it the way git describe does.
execute_process(
    COMMAND ${GIT_EXECUTABLE} -C ${I2PD_DIR} describe --tags --always
    OUTPUT_VARIABLE I2PD_GIT_VERSION OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE _describe_rc)
execute_process(
    COMMAND ${GIT_EXECUTABLE} -C ${I2PD_DIR} rev-parse --absolute-git-dir
    OUTPUT_VARIABLE _i2pd_git_dir OUTPUT_STRIP_TRAILING_WHITESPACE
    RESULT_VARIABLE _git_dir_rc)
if(NOT _describe_rc EQUAL 0 OR NOT _git_dir_rc EQUAL 0)
    message(FATAL_ERROR "the i2pd submodule at ${I2PD_DIR} has no git history to name its version")
endif()
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${_i2pd_git_dir}/HEAD)
target_compile_definitions(i2pd_bazarish PUBLIC GITVER=${I2PD_GIT_VERSION})

target_include_directories(i2pd_bazarish SYSTEM PUBLIC
    ${I2PD_DIR}/libi2pd
    ${I2PD_DIR}/libi2pd_client
    ${I2PD_DIR}/i18n)
if(Boost_INCLUDE_DIRS)
    target_include_directories(i2pd_bazarish SYSTEM PUBLIC ${Boost_INCLUDE_DIRS})
endif()

target_compile_features(i2pd_bazarish PUBLIC cxx_std_20)
# Vendored code is not linted; Boost.Asio 1.81's awaitable.hpp uses std::exchange without <utility>.
target_compile_options(i2pd_bazarish PRIVATE -w -include utility)

target_link_libraries(i2pd_bazarish PUBLIC
    OpenSSL::SSL OpenSSL::Crypto ZLIB::ZLIB ${I2PD_BOOST_PO} Threads::Threads)

file(GLOB I2PD_TORRENTS_SRC CONFIGURE_DEPENDS ${I2PD_DIR}/libi2pd_client/*.cpp)
add_library(i2pd_torrents_bazarish STATIC ${I2PD_TORRENTS_SRC})
add_library(Bazarish::I2pdTorrents ALIAS i2pd_torrents_bazarish)
target_compile_options(i2pd_torrents_bazarish PRIVATE -w -include utility)
find_package(Boost REQUIRED CONFIG COMPONENTS json url)
target_link_libraries(i2pd_torrents_bazarish PUBLIC i2pd_bazarish Boost::json Boost::url)
if(WIN32)
    # On MinGW the engine takes its paths through Boost.Filesystem by its own choice.
    find_package(Boost REQUIRED CONFIG COMPONENTS filesystem)
    target_link_libraries(i2pd_bazarish PUBLIC
        ws2_32 wsock32 iphlpapi crypt32 Boost::filesystem)
    # The engine's own MinGW defines; the API level stays private, Qt sets a higher one.
    target_compile_definitions(i2pd_bazarish PUBLIC WIN32_LEAN_AND_MEAN)
    target_compile_definitions(i2pd_bazarish PRIVATE WINVER=0x0602 _WIN32_WINNT=0x0602)
    # libstdc++ here defines _POSIX_THREADS by include order, and Asio's layout follows it.
    include(CheckCXXSourceCompiles)
    check_cxx_source_compiles(
        "#include <mutex>\n#include <thread>\n#ifndef _POSIX_THREADS\n#error\n#endif\nint main() { return 0; }"
        BAZARISH_STD_THREADS_ARE_POSIX)
    if(BAZARISH_STD_THREADS_ARE_POSIX)
        target_compile_definitions(i2pd_bazarish PUBLIC BOOST_ASIO_HAS_PTHREADS)
    endif()
elseif(NOT APPLE)
    # libatomic is GCC's runtime; Clang on macOS has the builtins and no such library.
    target_link_libraries(i2pd_bazarish PUBLIC atomic)
endif()
