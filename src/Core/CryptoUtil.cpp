#include "Core/CryptoUtil.h"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>

namespace sdk {

namespace {

std::string BytesToHex(const unsigned char* buf, unsigned int len) {
    static const char* kHex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (unsigned int i = 0; i < len; ++i) {
        out.push_back(kHex[(buf[i] >> 4) & 0xF]);
        out.push_back(kHex[buf[i] & 0xF]);
    }
    return out;
}

constexpr const char kMagicHeader[8] = {'S','a','l','t','e','d','_','_'};
constexpr int kPbkdf2Iters = 100000;

} // namespace

std::string Base64Encode(const std::vector<uint8_t>& data) {
    if (data.empty()) return {};
    static const char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back(kTbl[(v >> 6) & 0x3F]);
        out.push_back(kTbl[v & 0x3F]);
        i += 3;
    }
    if (i < data.size()) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < data.size()) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        out.push_back(kTbl[(v >> 18) & 0x3F]);
        out.push_back(kTbl[(v >> 12) & 0x3F]);
        out.push_back(i + 1 < data.size() ? kTbl[(v >> 6) & 0x3F] : '=');
        out.push_back('=');
    }
    return out;
}

std::string Base64EncodeString(const std::string& text) {
    std::vector<uint8_t> bytes(text.begin(), text.end());
    return Base64Encode(bytes);
}

bool Base64Decode(const std::string& encoded, std::vector<uint8_t>& out) {
    out.clear();
    static std::array<int8_t, 256> decTbl = [] {
        std::array<int8_t, 256> t{};
        t.fill(-1);
        const char* chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (int i = 0; i < 64; ++i) t[static_cast<unsigned char>(chars[i])] = static_cast<int8_t>(i);
        return t;
    }();

    std::string clean;
    clean.reserve(encoded.size());
    for (unsigned char c : encoded) {
        if (std::isspace(c)) continue;
        clean.push_back(static_cast<char>(c));
    }
    if (clean.empty() || (clean.size() % 4) != 0) return false;

    out.reserve((clean.size() / 4) * 3);
    for (size_t i = 0; i < clean.size(); i += 4) {
        int a = decTbl[static_cast<unsigned char>(clean[i])];
        int b = decTbl[static_cast<unsigned char>(clean[i + 1])];
        bool padC = (clean[i + 2] == '=');
        bool padD = (clean[i + 3] == '=');
        int c = padC ? 0 : decTbl[static_cast<unsigned char>(clean[i + 2])];
        int d = padD ? 0 : decTbl[static_cast<unsigned char>(clean[i + 3])];
        if (a < 0 || b < 0 || c < 0 || d < 0) return false;
        if (padC && !padD) return false;

        uint32_t v = (static_cast<uint32_t>(a) << 18) |
                     (static_cast<uint32_t>(b) << 12) |
                     (static_cast<uint32_t>(c) << 6) |
                     static_cast<uint32_t>(d);
        out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
        if (!padC) out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
        if (!padD) out.push_back(static_cast<uint8_t>(v & 0xFF));
    }
    return true;
}

bool Base64DecodeString(const std::string& encoded, std::string& out) {
    std::vector<uint8_t> bytes;
    if (!Base64Decode(encoded, bytes)) return false;
    out.assign(bytes.begin(), bytes.end());
    return true;
}

bool ComputeFileHashes(const std::string& filePath, FileHashes& out) {
    std::ifstream ifs(filePath, std::ios::binary);
    if (!ifs) return false;

    EVP_MD_CTX* ctx256 = EVP_MD_CTX_new();
    EVP_MD_CTX* ctx1   = EVP_MD_CTX_new();
    EVP_MD_CTX* ctxMd5 = EVP_MD_CTX_new();
    if (!ctx256 || !ctx1 || !ctxMd5) {
        if (ctx256) EVP_MD_CTX_free(ctx256);
        if (ctx1) EVP_MD_CTX_free(ctx1);
        if (ctxMd5) EVP_MD_CTX_free(ctxMd5);
        return false;
    }

    EVP_DigestInit_ex(ctx256, EVP_sha256(), nullptr);
    EVP_DigestInit_ex(ctx1, EVP_sha1(), nullptr);
    EVP_DigestInit_ex(ctxMd5, EVP_md5(), nullptr);

    std::vector<char> buf(65536);
    while (ifs) {
        ifs.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        std::streamsize got = ifs.gcount();
        if (got > 0) {
            EVP_DigestUpdate(ctx256, buf.data(), static_cast<size_t>(got));
            EVP_DigestUpdate(ctx1, buf.data(), static_cast<size_t>(got));
            EVP_DigestUpdate(ctxMd5, buf.data(), static_cast<size_t>(got));
        }
    }

    unsigned char d256[EVP_MAX_MD_SIZE], d1[EVP_MAX_MD_SIZE], dMd5[EVP_MAX_MD_SIZE];
    unsigned int l256 = 0, l1 = 0, lMd5 = 0;
    EVP_DigestFinal_ex(ctx256, d256, &l256);
    EVP_DigestFinal_ex(ctx1, d1, &l1);
    EVP_DigestFinal_ex(ctxMd5, dMd5, &lMd5);

    EVP_MD_CTX_free(ctx256);
    EVP_MD_CTX_free(ctx1);
    EVP_MD_CTX_free(ctxMd5);

    out.sha256 = BytesToHex(d256, l256);
    out.sha1   = BytesToHex(d1, l1);
    out.md5    = BytesToHex(dMd5, lMd5);
    return true;
}

std::string ComputeSha256Hex(const uint8_t* data, size_t len) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return {};
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, digest, &dlen);
    EVP_MD_CTX_free(ctx);
    return BytesToHex(digest, dlen);
}

std::string ComputeSha256File(const std::string& filePath) {
    FileHashes h;
    if (!ComputeFileHashes(filePath, h)) return {};
    return h.sha256;
}

bool EncryptFileAes256(const std::string& srcPath, const std::string& dstPath,
                       const std::string& password, std::string& errMsg) {
    std::ifstream ifs(srcPath, std::ios::binary);
    if (!ifs) {
        errMsg = "Cannot open input file for encryption: " + srcPath;
        return false;
    }
    std::ofstream ofs(dstPath, std::ios::binary);
    if (!ofs) {
        errMsg = "Cannot create encrypted output file: " + dstPath;
        return false;
    }

    unsigned char salt[8]{};
    if (RAND_bytes(salt, sizeof(salt)) != 1) {
        errMsg = "RAND_bytes failed";
        return false;
    }

    unsigned char keyIv[48]{}; // 32-byte key + 16-byte IV
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                          salt, sizeof(salt), kPbkdf2Iters, EVP_sha256(),
                          sizeof(keyIv), keyIv) != 1) {
        errMsg = "PKCS5_PBKDF2_HMAC failed";
        return false;
    }

    ofs.write(kMagicHeader, 8);
    ofs.write(reinterpret_cast<const char*>(salt), 8);

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        errMsg = "EVP_CIPHER_CTX_new failed";
        return false;
    }

    bool ok = (EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, keyIv, keyIv + 32) == 1);
    std::vector<unsigned char> inBuf(65536);
    std::vector<unsigned char> outBuf(65536 + EVP_MAX_BLOCK_LENGTH);

    while (ok && ifs) {
        ifs.read(reinterpret_cast<char*>(inBuf.data()), static_cast<std::streamsize>(inBuf.size()));
        std::streamsize got = ifs.gcount();
        if (got > 0) {
            int outLen = 0;
            if (EVP_EncryptUpdate(ctx, outBuf.data(), &outLen, inBuf.data(), static_cast<int>(got)) != 1) {
                ok = false;
                break;
            }
            if (outLen > 0) ofs.write(reinterpret_cast<const char*>(outBuf.data()), outLen);
        }
    }

    if (ok) {
        int finalLen = 0;
        if (EVP_EncryptFinal_ex(ctx, outBuf.data(), &finalLen) != 1) {
            ok = false;
        } else if (finalLen > 0) {
            ofs.write(reinterpret_cast<const char*>(outBuf.data()), finalLen);
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(keyIv, sizeof(keyIv));

    if (!ok || !ofs.good()) {
        errMsg = "AES-256-CBC encryption failed";
        return false;
    }
    return true;
}

bool DecryptFileAes256(const std::string& srcPath, const std::string& dstPath,
                       const std::string& password, std::string& errMsg) {
    std::ifstream ifs(srcPath, std::ios::binary);
    if (!ifs) {
        errMsg = "Cannot open encrypted file: " + srcPath;
        return false;
    }

    char header[8]{};
    unsigned char salt[8]{};
    ifs.read(header, 8);
    ifs.read(reinterpret_cast<char*>(salt), 8);
    if (!ifs || std::memcmp(header, kMagicHeader, 8) != 0) {
        errMsg = "Invalid encrypted archive header (expected OpenSSL Salted__ AES-256-CBC)";
        return false;
    }

    unsigned char keyIv[48]{};
    if (PKCS5_PBKDF2_HMAC(password.c_str(), static_cast<int>(password.size()),
                          salt, sizeof(salt), kPbkdf2Iters, EVP_sha256(),
                          sizeof(keyIv), keyIv) != 1) {
        errMsg = "PKCS5_PBKDF2_HMAC failed";
        return false;
    }

    std::ofstream ofs(dstPath, std::ios::binary);
    if (!ofs) {
        OPENSSL_cleanse(keyIv, sizeof(keyIv));
        errMsg = "Cannot create decrypted output file: " + dstPath;
        return false;
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        OPENSSL_cleanse(keyIv, sizeof(keyIv));
        errMsg = "EVP_CIPHER_CTX_new failed";
        return false;
    }

    bool ok = (EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), nullptr, keyIv, keyIv + 32) == 1);
    std::vector<unsigned char> inBuf(65536);
    std::vector<unsigned char> outBuf(65536 + EVP_MAX_BLOCK_LENGTH);

    while (ok && ifs) {
        ifs.read(reinterpret_cast<char*>(inBuf.data()), static_cast<std::streamsize>(inBuf.size()));
        std::streamsize got = ifs.gcount();
        if (got > 0) {
            int outLen = 0;
            if (EVP_DecryptUpdate(ctx, outBuf.data(), &outLen, inBuf.data(), static_cast<int>(got)) != 1) {
                ok = false;
                break;
            }
            if (outLen > 0) ofs.write(reinterpret_cast<const char*>(outBuf.data()), outLen);
        }
    }

    if (ok) {
        int finalLen = 0;
        if (EVP_DecryptFinal_ex(ctx, outBuf.data(), &finalLen) != 1) {
            ok = false;
        } else if (finalLen > 0) {
            ofs.write(reinterpret_cast<const char*>(outBuf.data()), finalLen);
        }
    }

    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(keyIv, sizeof(keyIv));

    if (!ok || !ofs.good()) {
        errMsg = "AES-256-CBC decryption failed (wrong password or corrupted file)";
        return false;
    }
    return true;
}

} // namespace sdk
