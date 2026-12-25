#include "Core/ArchiveUtil.h"
#include "Core/CryptoUtil.h"

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

namespace sdk {

namespace fs = std::filesystem;

namespace {

struct TarHeader {
    char name[100];
    char mode[8];
    char uid[8];
    char gid[8];
    char size[12];
    char mtime[12];
    char chksum[8];
    char typeflag;
    char linkname[100];
    char magic[6];
    char version[2];
    char uname[32];
    char gname[32];
    char devmajor[8];
    char devminor[8];
    char prefix[155];
    char pad[12];
};

static_assert(sizeof(TarHeader) == 512, "TarHeader must be 512 bytes");

void WriteOctal(char* dst, size_t width, uint64_t val) {
    char tmp[32]{};
    int digits = static_cast<int>(width > 1 ? width - 1 : 0);
    std::snprintf(tmp, sizeof(tmp), "%0*llo", digits, static_cast<unsigned long long>(val));
    std::memcpy(dst, tmp, width - 1);
    dst[width - 1] = '\0';
}

uint64_t ParseOctal(const char* src, size_t width) {
    uint64_t val = 0;
    for (size_t i = 0; i < width; ++i) {
        char c = src[i];
        if (c == '\0' || c == ' ') {
            if (val > 0) break;
            continue;
        }
        if (c >= '0' && c <= '7') {
            val = (val << 3) | static_cast<uint64_t>(c - '0');
        }
    }
    return val;
}

void FinalizeTarChecksum(TarHeader& hdr) {
    std::memset(hdr.chksum, ' ', sizeof(hdr.chksum));
    const unsigned char* p = reinterpret_cast<const unsigned char*>(&hdr);
    uint64_t sum = 0;
    for (size_t i = 0; i < sizeof(TarHeader); ++i) sum += p[i];
    std::snprintf(hdr.chksum, sizeof(hdr.chksum), "%06llo",
                  static_cast<unsigned long long>(sum));
    hdr.chksum[6] = '\0';
    hdr.chksum[7] = ' ';
}

bool WriteTarLongName(gzFile gz, const std::string& fullName) {
    TarHeader lh{};
    std::strncpy(lh.name, "././@LongLink", sizeof(lh.name) - 1);
    WriteOctal(lh.mode, sizeof(lh.mode), 0644);
    WriteOctal(lh.uid, sizeof(lh.uid), 0);
    WriteOctal(lh.gid, sizeof(lh.gid), 0);
    WriteOctal(lh.size, sizeof(lh.size), fullName.size() + 1);
    WriteOctal(lh.mtime, sizeof(lh.mtime), 0);
    lh.typeflag = 'L';
    std::memcpy(lh.magic, "ustar", 6);
    lh.version[0] = '0';
    lh.version[1] = '0';
    FinalizeTarChecksum(lh);

    if (gzwrite(gz, &lh, sizeof(lh)) != static_cast<int>(sizeof(lh))) return false;
    size_t len = fullName.size() + 1;
    if (gzwrite(gz, fullName.c_str(), static_cast<unsigned int>(len)) != static_cast<int>(len)) return false;
    size_t rem = len % 512;
    if (rem != 0) {
        char zeros[512]{};
        size_t pad = 512 - rem;
        if (gzwrite(gz, zeros, static_cast<unsigned int>(pad)) != static_cast<int>(pad)) return false;
    }
    return true;
}

bool WriteTarEntry(gzFile gz, const fs::path& fullPath, const std::string& relPath) {
    struct stat st{};
    if (lstat(fullPath.c_str(), &st) != 0) return true; // skip vanished proc files

    bool isDir = S_ISDIR(st.st_mode);
    bool isReg = S_ISREG(st.st_mode);
    if (!isDir && !isReg) return true; // skip sockets/FIFOs/devices

    std::string tarName = relPath;
    if (isDir && !tarName.empty() && tarName.back() != '/') tarName.push_back('/');

    if (tarName.size() >= 100) {
        if (!WriteTarLongName(gz, tarName)) return false;
    }

    TarHeader hdr{};
    std::strncpy(hdr.name, tarName.c_str(), sizeof(hdr.name) - 1);
    WriteOctal(hdr.mode, sizeof(hdr.mode), st.st_mode & 07777);
    WriteOctal(hdr.uid, sizeof(hdr.uid), st.st_uid);
    WriteOctal(hdr.gid, sizeof(hdr.gid), st.st_gid);
    uint64_t fsize = isReg ? static_cast<uint64_t>(st.st_size) : 0;
    WriteOctal(hdr.size, sizeof(hdr.size), fsize);
    WriteOctal(hdr.mtime, sizeof(hdr.mtime), static_cast<uint64_t>(st.st_mtime));
    hdr.typeflag = isDir ? '5' : '0';
    std::memcpy(hdr.magic, "ustar", 6);
    hdr.version[0] = '0';
    hdr.version[1] = '0';
    FinalizeTarChecksum(hdr);

    if (isReg) {
        std::ifstream ifs(fullPath, std::ios::binary);
        if (!ifs) return true; // unreadable file, skip without failing whole archive
        if (gzwrite(gz, &hdr, sizeof(hdr)) != static_cast<int>(sizeof(hdr))) return false;

        std::vector<char> buf(65536);
        uint64_t remaining = fsize;
        while (remaining > 0) {
            size_t toRead = static_cast<size_t>(std::min<uint64_t>(remaining, buf.size()));
            ifs.read(buf.data(), static_cast<std::streamsize>(toRead));
            std::streamsize got = ifs.gcount();
            if (got <= 0) {
                // File shrank while reading; zero-pad remaining declared size
                std::memset(buf.data(), 0, toRead);
                if (gzwrite(gz, buf.data(), static_cast<unsigned int>(toRead)) != static_cast<int>(toRead))
                    return false;
                remaining -= toRead;
                continue;
            }
            if (gzwrite(gz, buf.data(), static_cast<unsigned int>(got)) != static_cast<int>(got))
                return false;
            remaining -= static_cast<uint64_t>(got);
        }
        size_t rem = static_cast<size_t>(fsize % 512);
        if (rem != 0) {
            char zeros[512]{};
            size_t pad = 512 - rem;
            if (gzwrite(gz, zeros, static_cast<unsigned int>(pad)) != static_cast<int>(pad)) return false;
        }
    } else {
        if (gzwrite(gz, &hdr, sizeof(hdr)) != static_cast<int>(sizeof(hdr))) return false;
    }
    return true;
}

bool IsZeroBlock(const char* blk) {
    for (size_t i = 0; i < 512; ++i) {
        if (blk[i] != 0) return false;
    }
    return true;
}

bool IsSafeRelativePath(const fs::path& rel) {
    if (rel.is_absolute()) return false;
    for (const auto& part : rel) {
        if (part == "..") return false;
    }
    return true;
}

} // namespace

bool CreateTarGz(const std::string& sourceDir, const std::string& archivePath, std::string& errMsg) {
    std::error_code ec;
    if (!fs::exists(sourceDir, ec)) {
        errMsg = "Source directory does not exist: " + sourceDir;
        return false;
    }

    gzFile gz = gzopen(archivePath.c_str(), "wb6");
    if (!gz) {
        errMsg = "Failed to open tar.gz for writing: " + archivePath;
        return false;
    }

    fs::path basePath = fs::path(sourceDir);
    std::string rootName = basePath.filename().string();
    if (rootName.empty()) rootName = "CollectFile";

    bool ok = WriteTarEntry(gz, basePath, rootName);
    if (ok) {
        for (auto it = fs::recursive_directory_iterator(
                 basePath, fs::directory_options::skip_permission_denied, ec);
             !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
            fs::path rel = fs::relative(it->path(), basePath, ec);
            if (ec) {
                ec.clear();
                continue;
            }
            std::string entryName = rootName + "/" + rel.generic_string();
            if (!WriteTarEntry(gz, it->path(), entryName)) {
                ok = false;
                break;
            }
        }
    }

    if (ok) {
        char eofBlocks[1024]{};
        if (gzwrite(gz, eofBlocks, sizeof(eofBlocks)) != static_cast<int>(sizeof(eofBlocks))) {
            ok = false;
        }
    }

    int closeRc = gzclose(gz);
    if (!ok || closeRc != Z_OK) {
        errMsg = "Error writing tar.gz archive: " + archivePath;
        return false;
    }
    return true;
}

bool ExtractTarGz(const std::string& archivePath, const std::string& destDir, std::string& errMsg) {
    gzFile gz = gzopen(archivePath.c_str(), "rb");
    if (!gz) {
        errMsg = "Failed to open tar.gz archive: " + archivePath;
        return false;
    }

    std::error_code ec;
    fs::create_directories(destDir, ec);

    std::string pendingLongName;
    TarHeader hdr{};
    while (true) {
        int n = gzread(gz, &hdr, sizeof(hdr));
        if (n == 0) break;
        if (n != static_cast<int>(sizeof(hdr))) {
            gzclose(gz);
            errMsg = "Truncated tar header in: " + archivePath;
            return false;
        }
        if (IsZeroBlock(reinterpret_cast<const char*>(&hdr))) break;

        uint64_t fsize = ParseOctal(hdr.size, sizeof(hdr.size));
        std::string entryName;
        if (!pendingLongName.empty()) {
            entryName = pendingLongName;
            pendingLongName.clear();
        } else {
            std::string prefix(hdr.prefix, strnlen(hdr.prefix, sizeof(hdr.prefix)));
            std::string name(hdr.name, strnlen(hdr.name, sizeof(hdr.name)));
            entryName = prefix.empty() ? name : (prefix + "/" + name);
        }

        if (hdr.typeflag == 'L') {
            std::string buf(static_cast<size_t>(fsize), '\0');
            if (fsize > 0 && gzread(gz, buf.data(), static_cast<unsigned int>(fsize)) != static_cast<int>(fsize)) {
                gzclose(gz);
                errMsg = "Truncated GNU LongLink entry";
                return false;
            }
            while (!buf.empty() && buf.back() == '\0') buf.pop_back();
            pendingLongName = buf;
            size_t rem = static_cast<size_t>(fsize % 512);
            if (rem != 0) {
                char skip[512];
                gzread(gz, skip, static_cast<unsigned int>(512 - rem));
            }
            continue;
        }

        fs::path relPath = fs::path(entryName).lexically_normal();
        bool safe = IsSafeRelativePath(relPath) && !entryName.empty();
        fs::path outPath = fs::path(destDir) / relPath;

        if (hdr.typeflag == '5') {
            if (safe) fs::create_directories(outPath, ec);
        } else if (hdr.typeflag == '0' || hdr.typeflag == '\0') {
            std::ofstream ofs;
            if (safe) {
                fs::create_directories(outPath.parent_path(), ec);
                ofs.open(outPath, std::ios::binary);
            }
            std::vector<char> buf(65536);
            uint64_t remaining = fsize;
            while (remaining > 0) {
                unsigned int chunk = static_cast<unsigned int>(std::min<uint64_t>(remaining, buf.size()));
                int got = gzread(gz, buf.data(), chunk);
                if (got <= 0) {
                    gzclose(gz);
                    errMsg = "Truncated tar entry payload: " + entryName;
                    return false;
                }
                if (ofs.is_open()) ofs.write(buf.data(), got);
                remaining -= static_cast<uint64_t>(got);
            }
        } else {
            // Skip unknown/symlink payload if any
            uint64_t remaining = fsize;
            char skip[4096];
            while (remaining > 0) {
                unsigned int chunk = static_cast<unsigned int>(std::min<uint64_t>(remaining, sizeof(skip)));
                int got = gzread(gz, skip, chunk);
                if (got <= 0) break;
                remaining -= static_cast<uint64_t>(got);
            }
        }

        size_t rem = static_cast<size_t>(fsize % 512);
        if (rem != 0) {
            char skip[512];
            gzread(gz, skip, static_cast<unsigned int>(512 - rem));
        }
    }

    gzclose(gz);
    return true;
}

bool CreateEncryptedTarGz(const std::string& sourceDir, const std::string& archivePath,
                          const std::string& password, std::string& errMsg) {
    if (password.empty()) {
        return CreateTarGz(sourceDir, archivePath, errMsg);
    }
    std::string tmpTar = archivePath + ".tmp.tar.gz";
    if (!CreateTarGz(sourceDir, tmpTar, errMsg)) {
        return false;
    }
    bool ok = EncryptFileAes256(tmpTar, archivePath, password, errMsg);
    std::error_code ec;
    fs::remove(tmpTar, ec);
    return ok;
}

bool ExtractMaybeEncryptedArchive(const std::string& archivePath, const std::string& destDir,
                                  const std::string& password, std::string& errMsg) {
    std::ifstream ifs(archivePath, std::ios::binary);
    if (!ifs) {
        errMsg = "Cannot open archive: " + archivePath;
        return false;
    }
    char magic[8]{};
    ifs.read(magic, sizeof(magic));
    ifs.close();

    if (std::memcmp(magic, "Salted__", 8) == 0) {
        if (password.empty()) {
            errMsg = "Archive is AES-256 encrypted; password is required (--password)";
            return false;
        }
        std::string tmpTar = destDir + "/_decrypted_tmp.tar.gz";
        std::error_code ec;
        fs::create_directories(destDir, ec);
        if (!DecryptFileAes256(archivePath, tmpTar, password, errMsg)) {
            return false;
        }
        bool ok = ExtractTarGz(tmpTar, destDir, errMsg);
        fs::remove(tmpTar, ec);
        return ok;
    }
    return ExtractTarGz(archivePath, destDir, errMsg);
}

} // namespace sdk
