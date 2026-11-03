#ifndef HYPERII_CPP_HPP
#define HYPERII_CPP_HPP
/*
 * HyperII v3.0 — Modern C++20 RAII & std::span Zero-Copy Wrapper (ADR-312)
 */
#include <span>
#include <cstdint>
#include <utility>
#include "../../../crates/hyperii-ffi/include/hyperii_v3.h"

namespace hyperii::v3 {

class ArcBuffer {
public:
    explicit ArcBuffer(hyperii_arc_buf_t* raw = nullptr) noexcept : raw_(raw) {}
    ~ArcBuffer() noexcept {
        if (raw_) hyperii_arc_buf_release(raw_);
    }
    ArcBuffer(const ArcBuffer& other) noexcept
        : raw_(other.raw_ ? hyperii_arc_buf_clone(other.raw_) : nullptr) {}
    ArcBuffer(ArcBuffer&& other) noexcept
        : raw_(std::exchange(other.raw_, nullptr)) {}

    [[nodiscard]] std::span<const uint8_t> bytes() const noexcept {
        if (!raw_) return {};
        return { hyperii_arc_buf_ptr(raw_), hyperii_arc_buf_len(raw_) };
    }
private:
    hyperii_arc_buf_t* raw_;
};

} // namespace hyperii::v3
#endif
