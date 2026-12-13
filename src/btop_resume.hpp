// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <span>
#include <string>
#include <string_view>

//* Program Resume Protocol (OSC 7577)
//* Lets a terminal that sets OSC7577_TOKEN start btop again after the terminal restarts.
//* Specification: https://www.superlogical.com/rex/docs/build/program-resume
namespace Resume {

	//* Read and remove OSC7577_TOKEN from the environment and save the command used to start btop again
	void init(const std::span<const std::string_view> args);

	//* Tell the terminal how to start btop again, does nothing if the terminal did not supply a token
	void report();

	//* Remove the record from the terminal, sent only when the user quits
	void clear();

	//* Build the full OSC 7577 sequence for a body of key=value pairs
	auto sequence(const std::string_view body, const std::string_view token) -> std::string;

	auto base64(const std::string_view data) -> std::string;

	auto sha256_hex(const std::string_view data) -> std::string;
}
