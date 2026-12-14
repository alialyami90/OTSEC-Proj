// HR-25's sanitizer fuzz run (brief HR25-B3; docs/phase4/D4-hr25-design.md,
// section 5). The project's own file, linked into HR-25's two fuzz targets
// (dnp3_tcp, dnp3_udp) of all three builds alike: unpatched (C1p), option
// (i) alone (C2) and (i) with A (C2A). It is no part of the code under test.
// HR-23's mutator (hr23-crc-mutator.cc) is a separate file and unchanged.
//
// After libFuzzer's own mutation, in every FuzzBuffer chunk, in order:
// - each frame (05 64 followed by the rest of a 10-octet header) has its
//   header CRC recomputed, except that with probability HR25_FUZZ_BADCRC it
//   is left as mutated (row fuzz-badcrc);
// - the sequence share (row fuzz-seqshare): on each end (the chunk's is_orig
//   bit), a frame without FIR that follows a frame on that end is
//   renumbered to that frame's number + 1 mod 64, except that with
//   probability HR25_FUZZ_SEQ_P its number is left as mutated. This runs
//   before the frame's block CRCs are recomputed, so a renumbered frame
//   keeps valid CRCs;
// - each 16-octet block that the length octet announces and the chunk holds
//   whole has its CRC recomputed, except that with probability
//   HR25_FUZZ_BADCRC it is left as mutated (row fuzz-badcrc).
// Every draw comes from libFuzzer's Seed argument, through one generator
// seeded with it, in that order. A frame is numbered on its end only when
// its transport octet is in the chunk; link-only frames have none and are
// passed over. A frame whose transport octet lies past its chunk's end
// leaves its end with no number, so the next frame without FIR on that end
// is left as mutated, not renumbered after an older frame (D2's N4 on #823). Chunks are treated alike whatever their gap flag (bit 7,
// the harness's), since the UDP target delivers them and the TCP target
// drops their octets.
//
// The limit HR-23's mutator states stays: the fix-up works per chunk, so a
// frame that runs on into the next chunk keeps its later blocks' CRCs as
// mutated.
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace {

const unsigned char kMagic[4] = {0x01, 'P', 'K', 'T'}; // FuzzBuffer::PKT_MAGIC

// CRC-16/DNP: polynomial 0x3D65, reflected (0xA6BC), initial 0, complemented,
// written low octet first (IEEE 1815's link layer).
uint16_t dnp3_crc(const uint8_t* p, size_t n) {
    uint16_t c = 0;
    for ( size_t i = 0; i < n; i++ ) {
        c ^= p[i];
        for ( int b = 0; b < 8; b++ )
            c = (c & 1) ? (c >> 1) ^ 0xA6BC : c >> 1;
    }
    return ~c;
}

void put_crc(uint8_t* p, size_t n) {
    uint16_t c = dnp3_crc(p, n);
    p[n] = c & 0xFF;
    p[n + 1] = c >> 8;
}

// SplitMix64, seeded with libFuzzer's Seed argument.
struct Draw {
    uint64_t s;
    uint64_t next() {
        uint64_t z = (s += 0x9E3779B97F4A7C15ULL);
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        return z ^ (z >> 31);
    }
    // True with probability p.
    bool chance(double p) { return (double)(next() >> 11) * (1.0 / 9007199254740992.0) < p; }
};

struct Ends {
    int prev[2] = {-1, -1}; // the number of the last numbered frame on each end
};

size_t fix_octets(uint8_t* d, size_t n, int end, Ends& ends, Draw& r, double badcrc, double seq_p) {
    size_t frames = 0;
    size_t i = 0;
    while ( i + 10 <= n ) {
        if ( d[i] != 0x05 || d[i + 1] != 0x64 ) {
            i++;
            continue;
        }
        if ( ! r.chance(badcrc) )
            put_crc(d + i, 8);
        frames++;
        size_t user = d[i + 2] >= 5 ? d[i + 2] - 5 : 0;
        size_t j = i + 10;
        if ( user > 0 && j < n ) {
            uint8_t t = d[j];
            if ( ! (t & 0x40) && ends.prev[end] >= 0 && ! r.chance(seq_p) )
                d[j] = (uint8_t)((t & 0xC0) | ((ends.prev[end] + 1) & 0x3F));
            ends.prev[end] = d[j] & 0x3F;
        }
        else if ( user > 0 )
            ends.prev[end] = -1;
        while ( user > 0 ) {
            size_t b = user < 16 ? user : 16;
            if ( j + b + 2 > n )
                break;
            if ( ! r.chance(badcrc) )
                put_crc(d + j, b);
            j += b + 2;
            user -= b;
        }
        i = j;
    }
    return frames;
}

const uint8_t* find_magic(const uint8_t* p, const uint8_t* end) {
    for ( ; p + 4 <= end; p++ )
        if ( memcmp(p, kMagic, 4) == 0 )
            return p;
    return nullptr;
}

} // namespace

// Every chunk of a FuzzBuffer input, cut as FuzzBuffer::Next cuts it: from
// one PKT_MAGIC, past its flag octet, to the next PKT_MAGIC or the end.
// Returns the number of frames found. Exported for the unit tests
// (test_hr25_fuzz.py), which pass the shares; the fuzzers pass the pinned
// ones.
extern "C" size_t hr25_fix_buffer(uint8_t* data, size_t size, uint64_t seed, double badcrc, double seq_p) {
    const uint8_t* end = data + size;
    const uint8_t* m = find_magic(data, end);
    Draw r{seed};
    Ends ends;
    size_t frames = 0;
    while ( m && m + 5 < end ) {
        int is_orig = m[4] & 0x01;
        uint8_t* chunk = const_cast<uint8_t*>(m) + 5;
        const uint8_t* next = find_magic(chunk, end);
        size_t n = (next ? next : end) - chunk;
        frames += fix_octets(chunk, n, is_orig, ends, r, badcrc, seq_p);
        m = next;
    }
    return frames;
}

#ifndef HR25_NO_LIBFUZZER
// The shares come from hr25_fuzz.env by way of the build's CXXFLAGS
// (hr25_fuzz.sh build); a build without them does not compile.
#if ! defined(HR25_FUZZ_BADCRC) || ! defined(HR25_FUZZ_SEQ_P)
#error "HR25_FUZZ_BADCRC and HR25_FUZZ_SEQ_P must be defined"
#endif

extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t max_size);

extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned int seed) {
    size = LLVMFuzzerMutate(data, size, max_size);
    hr25_fix_buffer(data, size, seed, HR25_FUZZ_BADCRC, HR25_FUZZ_SEQ_P);
    return size;
}
#endif
