// Bazarish project (c) 2026
#pragma once

#include <bazarish/Bytes.hpp>

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <vector>

typedef struct OpusEncoder OpusEncoder;
typedef struct OpusDecoder OpusDecoder;

namespace bazarish {

inline constexpr int kCallSampleRate = 48000;
inline constexpr int kCallChannels = 1;
inline constexpr int kCallFrameMs = 20;
inline constexpr int kCallSamplesPerFrame = kCallSampleRate / 1000 * kCallFrameMs;
inline constexpr double kPcmFullScale = 32768.0;

// A share of full scale; 0 when there are no samples.
double pcmRms(std::span<const std::int16_t> pcm);

class AudioEncoder {
public:
    // With a bitrate every packet has the same size.
    explicit AudioEncoder(int bitrateBps = 0);

    Bytes encode(std::span<const std::int16_t> pcm);

private:
    struct Destroy {
        void operator()(OpusEncoder* encoder) const;
    };
    std::unique_ptr<OpusEncoder, Destroy> encoder_;
};

class AudioDecoder {
public:
    // Any rate Opus knows: 8, 12, 16, 24 or 48 kHz.
    explicit AudioDecoder(int sampleRate = kCallSampleRate);

    std::vector<std::int16_t> decode(const Bytes& packet);

private:
    struct Destroy {
        void operator()(OpusDecoder* decoder) const;
    };
    std::unique_ptr<OpusDecoder, Destroy> decoder_;
};

inline constexpr std::size_t kFrameLengthBytes = 2;
inline constexpr int kVoiceBitrateBps = 16000;
inline constexpr std::size_t kVoiceFrameBytes = kFrameLengthBytes + kVoiceBitrateBps / 8 * kCallFrameMs / 1000;

Bytes packOpusFrames(const std::vector<Bytes>& frames);
std::vector<Bytes> unpackOpusFrames(const Bytes& packed);

inline constexpr double kVoiceTargetRms = 0.10;
inline constexpr double kVoiceTargetPeak = 0.89;
inline constexpr double kVoiceMaxGain = 8.0;
inline constexpr double kVoiceSilenceRms = 0.001;
void normalizeVoicePcm(std::vector<std::int16_t>& pcm);

inline constexpr int kWaveformLevels = 16;
inline constexpr double kWaveformSilence = 0.01;
std::vector<std::uint8_t> voiceWaveform(const Bytes& packed, int bars);
inline constexpr int kVoiceWaveBars = 40;
// One hex digit per bar.
std::string voiceWaveformHex(const Bytes& packed);

class TimeStretch {
public:
    TimeStretch(std::vector<std::int16_t> pcm, double speed);

    std::size_t read(std::span<std::int16_t> out);

private:
    bool step();

    std::vector<std::int16_t> pcm_;
    std::vector<double> shape_;
    std::vector<double> pending_;
    std::size_t ready_ = 0;
    std::size_t read_ = 0;
    std::size_t passthrough_ = 0;
    int window_ = 0;
    int hopSynthesis_ = 0;
    int hopAnalysis_ = 0;
    bool stretching_ = false;
};

}  // namespace bazarish
