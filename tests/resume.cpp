// SPDX-License-Identifier: Apache-2.0

#include <string>

#include <gtest/gtest.h>

#include "btop_resume.hpp"

TEST(resume, sha256) {
	EXPECT_EQ(Resume::sha256_hex(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	EXPECT_EQ(Resume::sha256_hex("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	// 56 bytes, the padding needs a second block
	EXPECT_EQ(Resume::sha256_hex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
}

// Example reports from the Program Resume Protocol specification, token "dummy-token-replace-me"
TEST(resume, specification_examples) {
	const std::string token = "dummy-token-replace-me";

	const auto argv = Resume::base64("nvim") + ',' + Resume::base64("-S") + ',' + Resume::base64("/home/user/.local/state/nvim/sessions/8f2c1d.vim");
	EXPECT_EQ(argv, "bnZpbQ==,LVM=,L2hvbWUvdXNlci8ubG9jYWwvc3RhdGUvbnZpbS9zZXNzaW9ucy84ZjJjMWQudmlt");
	EXPECT_EQ(Resume::sequence("pid=74877:time=1795543200:argv=" + argv, token),
		"\x1b]7577;pid=74877:time=1795543200:argv=" + argv + ":mac=9dbb99bfb856749a87563839d7ce9062818d78cf25909db93f309e0cd3b1909b\x1b\\");

	EXPECT_EQ(Resume::sequence("pid=74877:time=1795543200:clear=1", token),
		"\x1b]7577;pid=74877:time=1795543200:clear=1:mac=c30603369f98fef581a4098be889175b0c74f0641e49f8b25f4326cb38f97c93\x1b\\");
}
