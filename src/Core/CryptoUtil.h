#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace sdk {

struct FileHashes {
    std::string sha256;
    std::string sha1;
    std::string md5;
};

// Base64 encode/decode (handles whitespace/newlines in input)
std::string Base64Encode(const std::vector<uint8_t>& data);
std::string Base64EncodeString(const std::string& text);
bool Base64Decode(const std::string& encoded, std::vector<uint8_t>& out);
bool Base64DecodeString(const std::string& encoded, std::string& out);

// Hash calculation using OpenSSL EVP (zero external tool dependency)
bool ComputeFileHashes(const std::string& filePath, FileHashes& out);
std::string ComputeSha256Hex(const uint8_t* data, size_t len);
std::string ComputeSha256File(const std::string& filePath);

// AES-256-CBC with PBKDF2-HMAC-SHA256 (OpenSSL "Salted__" compatible envelope)
bool EncryptFileAes256(const std::string& srcPath, const std::string& dstPath,
                       const std::string& password, std::string& errMsg);
bool DecryptFileAes256(const std::string& srcPath, const std::string& dstPath,
                       const std::string& password, std::string& errMsg);

} // namespace sdk
