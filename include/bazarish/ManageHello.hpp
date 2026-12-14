// Bazarish project (c) 2026
#pragma once

namespace bazarish {

// A management address answers GET kManageHelloPath unsigned with {"kind": ..., "version": ...}, so the
// app learns from the server itself what it is connecting to.
inline constexpr char kManageHelloPath[] = "/hello";
inline constexpr char kManageKindBot[] = "bot";
inline constexpr char kManageKindGateway[] = "gateway";
inline constexpr char kManageKindServer[] = "server";

}  // namespace bazarish
