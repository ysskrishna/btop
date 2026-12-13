// SPDX-License-Identifier: Apache-2.0

#include "btop_resume.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>

#include <fmt/format.h>
#include <unistd.h>

using std::string;
using std::string_view;

namespace Resume {
	namespace {
		string terminal_token;
		string argv_value;

		//? Minimum limits from the specification that every terminal accepts
		constexpr size_t max_length = 2048;
		constexpr size_t max_args = 64;

		//? Arguments with control characters (C0, DEL or C1) can't be reported
		auto has_control(const string_view arg) -> bool {
			for (size_t i = 0; i < arg.size(); ++i) {
				const auto c = static_cast<unsigned char>(arg[i]);
				if (c < 0x20 or c == 0x7f) return true;
				if (c == 0xc2 and i + 1 < arg.size() and (static_cast<unsigned char>(arg[i + 1]) & 0xe0) == 0x80) return true;
			}
			return false;
		}

		void write_report(const string_view body) {
			if (terminal_token.empty()) return;
			const auto osc = sequence(fmt::format("pid={}:time={}:{}", getpid(), std::time(nullptr), body), terminal_token);
			if (osc.size() > max_length) return;
			std::cout << osc << std::flush;
		}
	}

	void init(const std::span<const string_view> args) {
		const char* env_token = std::getenv("OSC7577_TOKEN");
		if (env_token == nullptr) return;
		terminal_token = env_token;

		//? btop reports for itself, so programs it starts should not get the token
		unsetenv("OSC7577_TOKEN");

		if (args.size() + 1 > max_args or std::ranges::any_of(args, has_control)) {
			terminal_token.clear();
			return;
		}

		//? Resume with the same arguments, "btop" is looked up on PATH so an updated install is found
		argv_value = base64("btop");
		for (const auto& arg : args) {
			argv_value += ',' + base64(arg);
		}
	}

	void report() {
		write_report("argv=" + argv_value);
	}

	void clear() {
		write_report("clear=1");
	}

	auto sequence(const string_view body, const string_view token) -> string {
		return fmt::format("\x1b]7577;{}:mac={}\x1b\\", body, sha256_hex(fmt::format("{}:{}", body, token)));
	}

	auto base64(const string_view data) -> string {
		static constexpr string_view chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
		string out;
		out.reserve((data.size() + 2) / 3 * 4);
		for (size_t i = 0; i < data.size(); i += 3) {
			uint32_t n = static_cast<unsigned char>(data[i]) << 16;
			if (i + 1 < data.size()) n |= static_cast<unsigned char>(data[i + 1]) << 8;
			if (i + 2 < data.size()) n |= static_cast<unsigned char>(data[i + 2]);
			out += chars[(n >> 18) & 63];
			out += chars[(n >> 12) & 63];
			out += (i + 1 < data.size() ? chars[(n >> 6) & 63] : '=');
			out += (i + 2 < data.size() ? chars[n & 63] : '=');
		}
		return out;
	}

	//* SHA-256 as described in FIPS 180-4
	auto sha256_hex(const string_view data) -> string {
		static constexpr std::array<uint32_t, 64> k = {
			0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
			0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
			0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
			0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
			0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
			0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
			0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
			0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
		};
		std::array<uint32_t, 8> hash = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

		//? Pad with a 1 bit and zeros to 56 bytes mod 64, then append the length in bits as big endian
		string msg {data};
		msg += '\x80';
		while (msg.size() % 64 != 56) msg += '\0';
		const uint64_t bits = static_cast<uint64_t>(data.size()) * 8;
		for (int i = 7; i >= 0; --i) msg += static_cast<char>((bits >> (i * 8)) & 0xff);

		for (size_t chunk = 0; chunk < msg.size(); chunk += 64) {
			std::array<uint32_t, 64> w {};
			for (size_t i = 0; i < 16; ++i) {
				for (size_t b = 0; b < 4; ++b) {
					w[i] = (w[i] << 8) | static_cast<unsigned char>(msg[chunk + i * 4 + b]);
				}
			}
			for (size_t i = 16; i < 64; ++i) {
				const uint32_t s0 = std::rotr(w[i - 15], 7) ^ std::rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
				const uint32_t s1 = std::rotr(w[i - 2], 17) ^ std::rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
				w[i] = w[i - 16] + s0 + w[i - 7] + s1;
			}

			auto [a, b, c, d, e, f, g, h] = hash;
			for (size_t i = 0; i < 64; ++i) {
				const uint32_t t1 = h + (std::rotr(e, 6) ^ std::rotr(e, 11) ^ std::rotr(e, 25)) + ((e & f) ^ (~e & g)) + k[i] + w[i];
				const uint32_t t2 = (std::rotr(a, 2) ^ std::rotr(a, 13) ^ std::rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
				h = g;
				g = f;
				f = e;
				e = d + t1;
				d = c;
				c = b;
				b = a;
				a = t1 + t2;
			}
			const std::array<uint32_t, 8> round = {a, b, c, d, e, f, g, h};
			for (size_t i = 0; i < 8; ++i) hash[i] += round[i];
		}

		string out;
		out.reserve(64);
		for (const auto word : hash) fmt::format_to(std::back_inserter(out), "{:08x}", word);
		return out;
	}
}
