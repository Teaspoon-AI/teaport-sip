// SPDX-License-Identifier: GPL-2.0-or-later
//
// The audio the brain sent for the caller, waiting to be played, and the marks in it.
//
// It belongs to one call at a time, named by its stream number: audio for any other is
// refused, so what a slow brain still sends for a call that has ended never reaches the
// next caller. push/mark/clear run on the brain-socket thread, pop on the media clock,
// begin/end on the SIP worker, takeNotices on the bridge's writer thread.
#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace teaport {

class Playout {
public:
    enum class Push { Ok, WrongStream, Full };
    enum class Mark { Ok, WrongStream, Full };
    // A mark to tell the brain about: played up to, or cleared before that.
    struct Notice {
        std::string callId, name;
        bool        cleared;
    };

    explicit Playout(std::size_t maxBytes, std::size_t maxMarks = 100)
        : maxBytes_(maxBytes), maxMarks_(maxMarks) {}

    // The buffer is now the call's, and empty.
    void begin(std::uint32_t stream, const std::string& callId) {
        std::lock_guard<std::mutex> lk(mtx_);
        dropLocked();
        stream_ = stream;
        callId_ = callId;
    }
    // The call has ended. Nothing if the buffer is another call's by now.
    void end(std::uint32_t stream) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (stream != stream_) return;
        dropLocked();
        stream_ = 0;
    }
    // The brain came or went: forget what the last one sent. Returns the bytes dropped.
    std::size_t drop() {
        std::lock_guard<std::mutex> lk(mtx_);
        return dropLocked();
    }

    Push push(std::uint32_t stream, const std::uint8_t* pcm, std::size_t len) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!stream || stream != stream_) return Push::WrongStream;
        if (len > maxBytes_ - audio_.size()) return Push::Full;
        audio_.insert(audio_.end(), pcm, pcm + len);
        return Push::Ok;
    }

    // A notice comes once everything pushed before now has been played.
    Mark mark(std::uint32_t stream, const std::string& name) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!stream || stream != stream_) return Mark::WrongStream;
        if (marks_.size() + notices_.size() >= maxMarks_) return Mark::Full;
        marks_.emplace_back(played_ + audio_.size(), name);
        reachLocked();
        return Mark::Ok;
    }

    // Drops the audio not played yet; its marks come back as cleared.
    bool clear(std::uint32_t stream) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!stream || stream != stream_) return false;
        audio_.clear();
        for (auto& m : marks_) notices_.push_back(Notice{callId_, std::move(m.second), true});
        marks_.clear();
        return true;
    }

    // Up to `cap` bytes to play now. Fewer when the buffer runs dry: the rest is silence.
    std::size_t pop(std::uint32_t stream, std::uint8_t* out, std::size_t cap) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!stream || stream != stream_) return 0;
        const std::size_t n = std::min(cap, audio_.size());
        const auto end = audio_.begin() + static_cast<std::ptrdiff_t>(n);
        std::copy(audio_.begin(), end, out);
        audio_.erase(audio_.begin(), end);
        played_ += n;
        reachLocked();
        return n;
    }

    bool hasNotices() {
        std::lock_guard<std::mutex> lk(mtx_);
        return !notices_.empty();
    }
    std::vector<Notice> takeNotices() {
        std::lock_guard<std::mutex> lk(mtx_);
        return std::exchange(notices_, {});
    }

private:
    void reachLocked() {
        while (!marks_.empty() && marks_.front().first <= played_) {
            notices_.push_back(Notice{callId_, std::move(marks_.front().second), false});
            marks_.pop_front();
        }
    }
    std::size_t dropLocked() {
        const std::size_t n = audio_.size();
        audio_.clear();
        marks_.clear();
        notices_.clear();
        played_ = 0;
        return n;
    }

    const std::size_t        maxBytes_, maxMarks_;
    std::mutex               mtx_;
    std::uint32_t            stream_ = 0;  // 0: no call
    std::string              callId_;
    std::deque<std::uint8_t> audio_;
    std::uint64_t            played_ = 0;  // bytes, of this call
    std::deque<std::pair<std::uint64_t, std::string>> marks_;  // by the byte they follow
    std::vector<Notice>      notices_;
};

}  // namespace teaport
