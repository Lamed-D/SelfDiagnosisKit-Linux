#pragma once

#include <string>

namespace sdk {

// Pure C++ POSIX USTAR tar.gz creator & extractor using zlib (zero external tar/gzip dependency).
// Also supports password-protected .tar.gz.enc (OpenSSL AES-256-CBC PBKDF2-SHA256 compatible:
// decryptable via `openssl enc -d -aes-256-cbc -pbkdf2 -iter 100000 -in file.tar.gz.enc -out file.tar.gz`).
bool CreateTarGz(const std::string& sourceDir, const std::string& archivePath, std::string& errMsg);
bool ExtractTarGz(const std::string& archivePath, const std::string& destDir, std::string& errMsg);

bool CreateEncryptedTarGz(const std::string& sourceDir, const std::string& archivePath,
                          const std::string& password, std::string& errMsg);
bool ExtractMaybeEncryptedArchive(const std::string& archivePath, const std::string& destDir,
                                  const std::string& password, std::string& errMsg);

} // namespace sdk
